class CpeMapping::PackageLinks
  def initialize
    @repositories = {}
    @package_ids = {}
    @connection = EcosystemsFaradayClient.build
    @connection.options.open_timeout = 10
    @connection.options.timeout = 30
    @registry_requests = 0
  end

  def sync
    linked = RelatedPackage.where(match_kind: 'cpe')
    scope = Advisory.where("osv_cpe_repositories <> '{}'::jsonb").or(Advisory.where(id: linked.select(:advisory_id)))
    scope.select(:id, :uuid, :identifiers, :osv_cpe_repositories, :packages, :withdrawn_at).find_in_batches do |batch|
      products = batch.flat_map { |advisory| (advisory.osv_cpe_repositories || {}).keys }.uniq
      mappings = CpeMapping.where(product_cpe: products).pluck(:product_cpe, :purls).to_h
      existing = linked.where(advisory_id: batch.map(&:id)).pluck(:advisory_id).to_set
      direct = direct_packages(batch)
      batch.each do |advisory|
        candidates = candidates_for(advisory, mappings)
        [advisory.uuid, *advisory.identifiers].each do |id|
          direct.fetch(id, []).each { |key| candidates.delete(key) }
        end
        reconcile(advisory, candidates) if candidates.any? || existing.include?(advisory.id)
      end
    end
    Rails.logger.info "CPE package linking checked #{@repositories.size} distinct packages and made #{@registry_requests} registry lookups"
  end

  def direct_packages(batch)
    ids = batch.flat_map { |advisory| [advisory.uuid, *advisory.identifiers] }.compact.uniq
    scope = Advisory.not_withdrawn.where("packages <> '[]'::jsonb")
    rows = scope.where(uuid: ids).or(scope.where('identifiers && ARRAY[?]::varchar[]', ids))
    direct = Hash.new { |h, id| h[id] = Set.new }
    rows.pluck(:uuid, :identifiers, :packages).each do |uuid, identifiers, packages|
      keys = packages.filter_map { |p| Package.identity_key(p['ecosystem'], p['package_name']) if p['ecosystem'].present? && p['package_name'].present? }
      [uuid, *identifiers].each { |id| direct[id].merge(keys) }
    end
    direct
  end

  def candidates_for(advisory, mappings)
    candidates = {}
    return candidates if advisory.withdrawn?

    (advisory.osv_cpe_repositories || {}).each do |product, repositories|
      purls = mappings.fetch(product, [])
      observed = repositories.filter_map { |url| CpeMapping.repository_key(url) }
      matching = observed & purls.filter_map { |purl| CpeMapping.repository_from_purl(purl) }
      next if matching.empty?
      purls.each do |purl|
        next if purl.include?('?') || purl.include?('#')
        package = PurlParser.parse(purl)
        next unless package && package[:version].nil?
        key = Package.identity_key(package[:ecosystem], package[:package_name])
        candidates[key] = matching | candidates.fetch(key, [])
      end
    end
    candidates
  end

  def reconcile(advisory, candidates)
    keep = []
    verified = []
    candidates.each do |key, repositories|
      repo = @repositories.fetch(key) { @repositories[key] = published_repository(key) }
      if repo == :unavailable
        id = Package.find_by_identity(*key)&.id
        keep << id if id
      elsif repositories.include?(repo)
        verified << (@package_ids[key] ||= synced_package_id(key))
      end
    end

    evidence = advisory.osv_cpe_repositories
    packages = advisory.packages
    withdrawn = advisory.withdrawn_at
    advisory.with_lock do
      next unless advisory.osv_cpe_repositories == evidence && advisory.packages == packages && advisory.withdrawn_at == withdrawn
      stale = advisory.related_packages.where(match_kind: 'cpe').where.not(package_id: keep + verified)
      stale.where(repo_package_count: nil).delete_all
      stale.includes(:package).each do |link|
        kind = RelatedPackage.compute_match_kind(name_match: link.name_match, repo_fork: link.repo_fork,
          package_ecosystem: link.package.ecosystem, advisory_ecosystems: advisory.ecosystems)
        link.update!(match_kind: kind)
      end
      rows = verified.map { |id| { advisory_id: advisory.id, package_id: id, match_kind: 'cpe' } }
      RelatedPackage.upsert_all(rows, unique_by: [:advisory_id, :package_id], update_only: [:match_kind]) if rows.any?
    end
  end

  def synced_package_id(key)
    package = Package.find_or_create_by_identity(*key)
    package.sync_async unless package.last_synced_at && package.last_synced_at > 1.day.ago
    package.id
  end

  def published_repository(key)
    package = Package.find_by_identity(*key) || Package.new(ecosystem: key.first, name: key.last)
    if package.last_synced_at && package.last_synced_at > 1.day.ago
      return CpeMapping.repository_key(package.repository_url)
    end
    return :unavailable unless package.registry

    path = "/api/v1#{package.escaped_registry_package_path}"
    missing_key = ['cpe-missing-package', path]
    return if Rails.cache.read(missing_key)

    @registry_requests += 1
    response = @connection.get(path)
    if response.status == 404 || response.status == 410
      Rails.cache.write(missing_key, true, expires_in: 2.days)
      return
    end
    unless response.success? && response.body.is_a?(Hash) && response.body['name'].present?
      Rails.logger.warn "Could not verify repository for #{key.join('/')}: HTTP #{response.status}"
      return :unavailable
    end
    return unless Package.identity_key(response.body['ecosystem'].to_s, response.body['name']) == key
    CpeMapping.repository_key(response.body['repository_url'])
  rescue Faraday::Error => error
    Rails.logger.warn "Could not verify repository for #{key.join('/')}: #{error.message}"
    :unavailable
  end
end
