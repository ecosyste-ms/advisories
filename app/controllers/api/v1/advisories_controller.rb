class Api::V1::AdvisoriesController < Api::V1::ApplicationController
  rescue_from Advisory::InvalidVersionFilter, CpeMapping::InvalidName, GenericPurlLookup::InvalidPurl do |error|
    render json: { error: error.message }, status: :bad_request
  end

  def index
    scope = Advisory.all
    
    scope = scope.severity(params[:severity]) if params[:severity].present?
    if params[:ecosystem].present? && params[:package_name].present?
      scope = scope.for_package(params[:ecosystem], params[:package_name])
    elsif params[:ecosystem].present?
      scope = scope.ecosystem(params[:ecosystem])
    elsif params[:package_name].present?
      scope = scope.package_name(params[:package_name])
    end
    scope = scope.repository_url(params[:repository_url]) if params[:repository_url].present?
    scope = scope.source_kind(params[:source]) if params[:source].present?

    scope = scope.created_after(params[:created_after]) if params[:created_after].present?
    scope = scope.updated_after(params[:updated_after]) if params[:updated_after].present?

    if params[:version].present?
      scope = scope.affecting_version(params[:ecosystem], params[:package_name], params[:version])
    end

    sort = params[:sort].presence || 'published_at'
    order = params[:order].presence || 'desc'
    unless sort.is_a?(String) && order.is_a?(String)
      render json: { error: 'sort and order must be comma-separated strings' }, status: :bad_request
      return
    end

    columns = sort.split(',', -1).map(&:strip)
    directions = order.split(',', -1).map { |direction| direction.strip.downcase }
    unless columns.all? { |column| Advisory.column_names.include?(column) }
      render json: { error: 'sort must contain valid advisory column names' }, status: :bad_request
      return
    end
    unless directions.all? { |direction| %w[asc desc].include?(direction) } && directions.size <= columns.size
      render json: { error: 'order must contain asc or desc, with at most one direction per sort field' }, status: :bad_request
      return
    end
    scope = scope.order_by_cve_scores(columns.each_with_index.to_h { |column, index| [column, directions[index] || 'desc'] })

    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour
    @pagy, @advisories = pagy(scope.includes(:source, :nvd_repository_urls))
    Advisory.preload_cve_data(@advisories)
  end

  def show
    @advisory = Advisory.find_by_uuid!(params[:id])
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour
    urls = @advisory.all_affected_repository_urls
    if @advisory.osv_affected_details?
      fresh_when etag: [@advisory, urls, @advisory.cve_data, @advisory.osv_git_ranges, :osv_affected]
    elsif @advisory.osv_git_ranges.present?
      fresh_when etag: [@advisory, urls, @advisory.cve_data, @advisory.osv_git_ranges]
    elsif @advisory.cve_data.any?
      fresh_when etag: [@advisory, urls, @advisory.cve_data]
    elsif urls == Array(@advisory.affected_repository_urls)
      fresh_when @advisory
    else
      fresh_when etag: [@advisory, urls]
    end
  end

  def packages
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour

    result = Rails.cache.fetch("api_advisory_packages", expires_in: 1.hour) do
      Advisory.packages
    end
    render json: result
  end

  def related_packages
    @advisory = Advisory.find_by_uuid!(params[:id])
    @related_packages = @advisory.related_packages.includes(:package)
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour
  end

  def downstream_releases
    @advisory = Advisory.find_by_uuid!(params[:id])
    @pagy, @releases = pagy(@advisory.downstream_releases.order(:distribution, :package_name, :version))
    @patch_counts = PatchOccurrence.where(patch_release_id: @releases.map(&:id)).group(:patch_release_id).count
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour
  end

  def lookup
    purl = params[:purl]
    repository_url = params[:repository_url]

    if purl.blank? && repository_url.blank? && params[:cpe].nil?
      render json: { error: 'purl, repository_url or cpe parameter is required' }, status: :bad_request
      return
    end

    lookup_coverage = nil
    if purl.is_a?(String) && purl.match?(%r{\Apkg:generic/}i)
      scope, lookup_coverage = GenericPurlLookup.lookup_with_coverage(purl)
    elsif purl.is_a?(String) && purl.match?(%r{\Apkg:conda/}i)
      scope, lookup_coverage = CondaPypiMapping.advisories_for_with_coverage(purl)
    elsif purl.present?
      parsed_purl = PurlParser.parse(purl)

      if parsed_purl.nil?
        render json: { error: 'Invalid PURL format' }, status: :bad_request
        return
      end

      scope = if parsed_purl[:version].present?
        webjar_scope, webjar_coverage = Webjar.advisories_for_with_coverage(parsed_purl) { no_store }
        direct_scope, direct_coverage = Advisory.affecting_version_with_coverage(parsed_purl[:ecosystem], parsed_purl[:package_name], parsed_purl[:version], package_uuid: parsed_purl[:uuid])
        lookup_coverage = [direct_coverage, webjar_coverage].include?('evaluated') ? 'evaluated' : 'none'
        direct_scope.or(webjar_scope)
      else
        candidates = Advisory.for_package_or_cpe_match(parsed_purl[:ecosystem], parsed_purl[:package_name])
        if parsed_purl[:uuid]
          candidates = candidates.with_package_uuid(parsed_purl[:ecosystem], parsed_purl[:package_name], parsed_purl[:uuid])
        end
        lookup_coverage = candidates.exists? ? 'evaluated' : 'none'
        candidates
      end
      @purl = purl
    elsif repository_url.present?
      scope = Advisory.repository_url(repository_url)
    else
      scope, lookup_coverage = CpeMapping.advisories_for_with_coverage(params[:cpe])
    end

    response.headers['X-Lookup-Coverage'] = lookup_coverage if lookup_coverage
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour unless response.cache_control[:no_store]

    @advisories = deduplicate_by_cve(scope)
    Advisory.preload_cve_data(@advisories)
  end

  def deduplicate_by_cve(scope)
    no_cve_condition = "NOT EXISTS (SELECT 1 FROM unnest(identifiers) AS ident WHERE ident LIKE 'CVE-%')"
    has_cve_condition = "EXISTS (SELECT 1 FROM unnest(identifiers) AS ident WHERE ident LIKE 'CVE-%')"

    no_cve_ids = scope.where(no_cve_condition).pluck(:id)

    with_cve_sql = scope.where(has_cve_condition).to_sql

    deduped_ids = Advisory.connection.select_values(<<~SQL)
      SELECT DISTINCT ON (cve) id
      FROM (
        SELECT a.id, a.packages, a.withdrawn_at, (SELECT ident FROM unnest(a.identifiers) AS ident WHERE ident LIKE 'CVE-%' LIMIT 1) AS cve
        FROM (#{with_cve_sql}) AS a
      ) AS with_cves
      ORDER BY cve, (withdrawn_at IS NULL) DESC, jsonb_array_length(packages) DESC, id DESC
    SQL

    Advisory.where(id: no_cve_ids + deduped_ids).includes(:source, :nvd_repository_urls)
  end
end
