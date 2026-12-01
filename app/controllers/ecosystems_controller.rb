class EcosystemsController < ApplicationController
  RELEASE_LIMIT = 20
  MATCH_FILTERS = %w[direct potential].freeze

  def index
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour

    advisory_counts = Rails.cache.fetch("ecosystems_advisory_counts", expires_in: 1.hour) do
      Advisory.not_withdrawn.ecosystem_counts.to_h
    end
    package_counts = cached_package_counts
    related_advisory_counts = Rails.cache.fetch("ecosystems_related_advisory_counts", expires_in: 1.hour) do
      RelatedPackage.joins(:package).group("packages.ecosystem").count("DISTINCT advisory_id")
    end

    ecosystems = (advisory_counts.keys + package_counts.keys + related_advisory_counts.keys).uniq

    @ecosystems = ecosystems.map do |ecosystem|
      registry = Registry.find_by_ecosystem(ecosystem)
      {
        name: ecosystem,
        advisory_count: advisory_counts[ecosystem] || 0,
        related_advisory_count: related_advisory_counts[ecosystem] || 0,
        package_count: package_counts[ecosystem] || 0,
        registry: registry
      }
    end.sort_by { |e| -e[:package_count] }
  end

  def show
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour

    @ecosystem = params[:ecosystem_id]
    @registry = Registry.find_by_ecosystem(@ecosystem)
    @match = params[:match] if MATCH_FILTERS.include?(params[:match])
    feed = request.format.atom?
    related_ids = Rails.cache.fetch("ecosystem_#{@ecosystem.downcase}_related_advisory_ids", expires_in: 1.hour) do
      Advisory.related_advisory_ids(@ecosystem).distinct.pluck(:advisory_id)
    end

    unless feed
      @package_count = cached_package_counts[@ecosystem] || 0
      @match_counts = Rails.cache.fetch("ecosystem_#{@ecosystem}_match_counts", expires_in: 1.hour) do
        {
          'direct' => Advisory.not_withdrawn.ecosystem(@ecosystem).count,
          'potential' => Advisory.not_withdrawn.potentially_affecting_ecosystem(@ecosystem, related_ids: related_ids).count
        }
      end
    end

    scope = case @match
            when 'direct' then Advisory.not_withdrawn.ecosystem(@ecosystem)
            when 'potential' then Advisory.not_withdrawn.potentially_affecting_ecosystem(@ecosystem, related_ids: related_ids)
            else Advisory.not_withdrawn.affecting_ecosystem(@ecosystem, related_ids: related_ids)
            end

    unless feed
      @severities = Rails.cache.fetch(scope_cache_key("ecosystem_#{@ecosystem}_severities", scope), expires_in: 1.hour) do
        scope.where.not(severity: nil).group(:severity).count.to_a.sort_by{|a| a[1]}.reverse
      end
    end
    scope = scope.severity(params[:severity]) if params[:severity].present?

    unless feed
      cache_key = scope_cache_key("ecosystem_#{@ecosystem}_package_counts", scope)
      @packages = Rails.cache.fetch(cache_key, expires_in: 1.hour) do
        scope.ecosystem_package_counts(@ecosystem, include_related: @match != 'direct').first(FACET_LIMIT)
      end
    end
    if params[:package_name].present?
      scope = @match == 'direct' ? scope.for_package(@ecosystem, params[:package_name]) : scope.affecting_package(@ecosystem, params[:package_name])
    end

    unless feed
      cache_key = scope_cache_key("ecosystem_#{@ecosystem}_repository_urls", scope)
      @repository_urls = Rails.cache.fetch(cache_key, expires_in: 1.hour) do
        scope.group(:repository_url).count.to_a.sort_by{|a| a[1]}.reverse.first(FACET_LIMIT)
      end
    end
    scope = scope.repository_url(params[:repository_url]) if params[:repository_url].present?

    scope = scope.created_after(params[:created_after]) if params[:created_after].present?
    scope = scope.updated_after(params[:updated_after]) if params[:updated_after].present?

    count = Rails.cache.fetch(scope_cache_key("ecosystem_#{@ecosystem}_count", scope), expires_in: 1.hour) { scope.count }
    scope = scope.sorted_for_listing(params[:sort], params[:order])

    @pagy, @advisories = pagy(scope.includes(:source), count: count)
    if feed
      render "advisories/feed"
    elsif @match != 'direct'
      load_related_packages_for_page
    end
  end

  def packages
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour

    @ecosystem = params[:ecosystem_id]
    @registry = Registry.find_by_ecosystem(@ecosystem)
    scope = Package.ecosystem(@ecosystem)

    if params[:related].present?
      scope = scope.where(id: RelatedPackage.select(:package_id))
    end

    scope = scope.order(advisories_count: :desc)
    @pagy, @packages = pagy(scope)
  end

  def package
    @ecosystem = params[:ecosystem_id]
    @package_name = params[:package_name]
    # The wildcard route includes the extension in the package name.
    if request.format.atom? && params[:format].blank? && !request.accepts.include?(Mime[:atom])
      request.format = :html
      self.formats = [:html]
    end
    @registry = Registry.find_by_ecosystem(@ecosystem)
    @package = Package.find_by_identity(@ecosystem, @package_name)
    @patches_tab = params[:tab] == 'patches'
    if @patches_tab
      return head :not_acceptable if request.format.atom?

      load_package_patches
    else
      load_package_advisories
    end
    expires_in 1.hour, public: true, stale_while_revalidate: 1.hour
    render "advisories/feed" if request.format.atom?
  rescue Advisory::InvalidVersionFilter => error
    render plain: error.message, status: :bad_request
  end

  def cached_package_counts
    Rails.cache.fetch("ecosystems_package_counts", expires_in: 1.hour) { Package.group(:ecosystem).count }
  end

  def load_related_packages_for_page
    advisory_ids = @advisories.map(&:id)
    @direct_advisory_ids = @advisories.select { |advisory| advisory.ecosystems.any? { |e| e.to_s.casecmp?(@ecosystem) } }.map(&:id).to_set
    potential_ids = advisory_ids.reject { |id| @direct_advisory_ids.include?(id) }
    @related_packages_by_advisory = RelatedPackage.joins(:package)
      .where(packages: { ecosystem: @ecosystem.downcase }, advisory_id: potential_ids)
      .select('related_packages.advisory_id, related_packages.match_kind, packages.name AS package_name')
      .order('packages.name')
      .group_by(&:advisory_id)
  end

  def load_package_patches
    releases = PatchRelease.for_package(@ecosystem, @package_name, version: params[:version])
    matches = PatchOccurrence.where(patch_release: releases)
    @pagy, @patches = pagy(Patch.where(id: matches.select(:patch_id)).order(:id))
    @occurrences = matches.where(patch_id: @patches.map(&:id)).preload(:patch_release).order(:id).group_by(&:patch_id)
    repackaged = releases.where.not(upstream_package_name: nil).order(:distribution, :package_name, :version).limit(RELEASE_LIMIT)
    @release_advisories = repackaged.index_with { |release| release.upstream_advisories.order(:uuid).to_a }
  end

  def load_package_advisories
    package_matches = Package.for_identities([[@ecosystem, @package_name]])

    direct_scope = Advisory.not_withdrawn.for_package(@ecosystem, @package_name)

    if params[:version].present?
      scope = direct_scope.affecting_version(@ecosystem, @package_name, params[:version])
      @direct_advisory_ids = scope.pluck(:id).to_set
    elsif @package
      related_ids = RelatedPackage.where(package_id: package_matches.select(:id)).pluck(:advisory_id)
      @direct_advisory_ids = direct_scope.pluck(:id).to_set
      scope = Advisory.not_withdrawn.where(id: @direct_advisory_ids + related_ids)
    else
      @direct_advisory_ids = Set.new
      scope = direct_scope
    end

    feed = request.format.atom?
    @severities = scope.where.not(severity: nil).group(:severity).count.to_a.sort_by{|a| a[1]}.reverse unless feed
    scope = scope.severity(params[:severity]) if params[:severity].present?

    unless feed
      cache_key = scope_cache_key("ecosystem_#{@ecosystem}_package_#{@package_name}_repository_urls", scope)
      @repository_urls = Rails.cache.fetch(cache_key, expires_in: 1.hour) do
        scope.group(:repository_url).count.to_a.sort_by{|a| a[1]}.reverse
      end
    end
    scope = scope.repository_url(params[:repository_url]) if params[:repository_url].present?

    scope = scope.created_after(params[:created_after]) if params[:created_after].present?
    scope = scope.updated_after(params[:updated_after]) if params[:updated_after].present?

    scope = scope.sorted_for_listing(params[:sort], params[:order])

    @pagy, @advisories = pagy(scope.includes(:source))

    if @package && !feed
      @related_packages_by_advisory = RelatedPackage.where(package_id: package_matches.select(:id)).order(:id).index_by(&:advisory_id)
    end
  end
end
