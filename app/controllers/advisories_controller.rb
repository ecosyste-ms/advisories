class AdvisoriesController < ApplicationController
  PATCH_LIMIT = 100

  def index
    # Redirect to new ecosystem and package routes
    feed_format = :atom if request.format.atom?
    package_name = params[:package_name] || params[:name]

    if params[:ecosystem].present? && package_name.present?
      redirect_to ecosystem_package_path(params[:ecosystem], package_name, version: params[:version], format: feed_format), status: :moved_permanently
      return
    elsif params[:ecosystem].present?
      redirect_to ecosystem_path(params[:ecosystem], format: feed_format), status: :moved_permanently
      return
    elsif package_name.present?
      # Look up package by name only
      packages = Package.named(package_name).select('DISTINCT ecosystem').limit(2).to_a
      if packages.length == 1
        package = Package.find_by_identity(packages.first.ecosystem, package_name)
        redirect_to ecosystem_package_path(package.ecosystem, package.name, version: params[:version], format: feed_format), status: :moved_permanently
        return
      end
    end

    scope = Advisory.not_withdrawn

    unless feed_format
      @sources = Rails.cache.fetch("advisories_sources", expires_in: 1.hour) do
        Source.joins(:advisories).group(:id).order(:name).count.to_a.map { |id, count| [Source.find(id), count] }
      end
    end
    scope = scope.source_kind(params[:source]) if params[:source].present?

    unless feed_format
      @severities = Rails.cache.fetch(scope_cache_key("advisories_severities", scope), expires_in: 1.hour) do
        scope.where.not(severity: nil).group(:severity).count.to_a.sort_by{|a| a[1]}.reverse
      end
    end
    scope = scope.severity(params[:severity]) if params[:severity].present?

    unless feed_format
      cache_key = scope_cache_key("advisories_ecosystem_counts", scope)
      @ecosystems = Rails.cache.fetch(cache_key, expires_in: 1.hour) do
        scope.ecosystem_counts
      end

      cache_key = scope_cache_key("advisories_package_counts", scope)
      @packages = Rails.cache.fetch(cache_key, expires_in: 1.hour) do
        scope.package_counts.first(FACET_LIMIT)
      end

      cache_key = scope_cache_key("advisories_repository_urls", scope)
      @repository_urls = Rails.cache.fetch(cache_key, expires_in: 1.hour) do
        scope.group(:repository_url).count.to_a.sort_by{|a| a[1]}.reverse.first(FACET_LIMIT)
      end
    end
    scope = scope.repository_url(params[:repository_url]) if params[:repository_url].present?

    scope = scope.created_after(params[:created_after]) if params[:created_after].present?
    scope = scope.updated_after(params[:updated_after]) if params[:updated_after].present?

    count = Rails.cache.fetch(scope_cache_key("advisories_count", scope), expires_in: 1.hour) { scope.count }
    scope = scope.sorted_for_listing(params[:sort], params[:order])

    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour

    @pagy, @advisories = pagy(scope.includes(:source), count: count)
    render "advisories/feed" if request.format.atom?
  end

  def recent_advisories_data
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour

    @recent_advisories = Rails.cache.fetch("all_recent_advisories_data", expires_in: 1.hour) do
      Advisory.where('published_at > ?', 3.months.ago.beginning_of_day).group_by_day(:published_at).count
    end
    render json: @recent_advisories
  end

  def show
    @advisory = Advisory.find_by!(uuid: params[:id])
    @patch_occurrences = @advisory.patch_occurrences.preload(:patch, :patch_release).order(:id).limit(PATCH_LIMIT).to_a
    @downstream_releases = @advisory.downstream_releases.order(:distribution, :package_name, :version).limit(PATCH_LIMIT).to_a
    related = @advisory.related_packages.joins(:package).order(:id)
      .pluck(:package_id, :match_kind, 'packages.name', 'packages.ecosystem', 'packages.latest_release_number')
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour
    fresh_when etag: [@advisory, @advisory.cve_data, related, @patch_occurrences.map { |occurrence| [occurrence.id, occurrence.patch_id, occurrence.advisory_ids, occurrence.declaration] },
      @downstream_releases.map { |release| [release.id, release.upstream_package_name, release.upstream_version] }]
  end
end
