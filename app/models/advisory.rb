class Advisory < ApplicationRecord
  include CveData
  include VersionNormalization

  class InvalidVersionFilter < ArgumentError; end

  belongs_to :source

  has_many :related_packages, dependent: :delete_all
  has_many :nvd_repository_links
  has_many :nvd_repository_urls, -> { select(:id, :advisory_id, :repository_url) }, class_name: 'NvdRepositoryLink'
  has_many :related_package_records, through: :related_packages, source: :package

  validates :uuid, presence: true, uniqueness: true

  counter_culture :source

  scope :ecosystem, ->(ecosystem) { where("packages @> ?::jsonb", [{ecosystem: ecosystem.downcase}].to_json) }
  scope :package_name, ->(package_name) { 
    where("packages @> ?::jsonb", [{package_name: package_name}].to_json)
      .or(where("packages @> ?::jsonb", [{package_name: package_name.downcase}].to_json))
      .or(where("EXISTS (SELECT 1 FROM jsonb_array_elements(packages) AS p WHERE LOWER(p->>'package_name') = LOWER(?))", package_name))
  }
  # Must match the expression in index_advisories_on_folded_package_names. Folding
  # every name narrows the candidates; the per-package check applies each ecosystem's rules.
  FOLDED_PACKAGE_NAMES = "(#{Package.fold_name_sql("jsonb_path_query_array(packages, '$[*].package_name')::text")}::jsonb)".freeze

  scope :for_package, ->(ecosystem, package_name) {
    ecosystem = ecosystem.downcase
    name = ecosystem == 'pypi' ? Package.fold_name_sql('%s') : 'lower(%s)'
    matches = ecosystem(ecosystem)
      .where("#{FOLDED_PACKAGE_NAMES} @> #{Package.fold_name_sql('jsonb_build_array(?::text)::text')}::jsonb", package_name)
      .where(
        "EXISTS (SELECT 1 FROM jsonb_array_elements(packages) AS p " \
        "WHERE p->>'ecosystem' = ? AND #{name % "p->>'package_name'"} = #{name % '?'})",
        ecosystem, package_name
      )

    # Kernel advisories list many variants. Try containment before expanding the array.
    next matches unless %w[ubuntu debian].include?(ecosystem) && package_name.to_s.match?(/\Alinux(?:-|\z)/i)

    exact = [{ ecosystem: ecosystem, package_name: package_name.to_s.downcase }]
    where("packages @> ?::jsonb", exact.to_json).or(matches)
  }
  scope :with_package_uuid, ->(ecosystem, package_name, uuid) {
    ecosystem = ecosystem.downcase
    name = ecosystem == 'pypi' ? Package.fold_name_sql('%s') : 'lower(%s)'
    where(
      "EXISTS (SELECT 1 FROM jsonb_array_elements(packages) AS p " \
      "WHERE p->>'ecosystem' = ? AND #{name % "p->>'package_name'"} = #{name % '?'} AND p->>'uuid' = ?)",
      ecosystem, package_name, uuid
    )
  }

  # Advisories that list a package in the ecosystem, plus advisories linked to
  # one of the ecosystem's packages through a shared source repository.
  # A caller that already has the related advisory ids can pass them in place of the join.
  scope :affecting_ecosystem, ->(ecosystem, related_ids: nil) {
    if related_ids
      next where("advisories.packages @> ?::jsonb OR advisories.id = ANY(?::bigint[])",
        [{ecosystem: ecosystem.downcase}].to_json, "{#{related_ids.map(&:to_i).join(',')}}")
    end
    direct = unscoped.ecosystem(ecosystem).select(:id)
    where("advisories.id IN (#{direct.to_sql} UNION #{Advisory.related_advisory_ids(ecosystem).to_sql})")
  }
  # Advisories linked to the ecosystem only through related packages.
  scope :potentially_affecting_ecosystem, ->(ecosystem, related_ids: nil) {
    where(id: related_ids || Advisory.related_advisory_ids(ecosystem))
      .where.not("packages @> ?::jsonb", [{ecosystem: ecosystem.downcase}].to_json)
  }
  scope :affecting_package, ->(ecosystem, package_name) {
    direct = unscoped.for_package(ecosystem, package_name).select(:id)
    related = RelatedPackage.where(package_id: Package.for_identities([[ecosystem, package_name]]).select(:id)).select(:advisory_id)
    where("advisories.id IN (#{direct.to_sql} UNION #{related.to_sql})")
  }
  scope :severity, ->(severity) { where(severity: severity) }
  scope :repository_url, ->(url) {
    key = git_repository_key(url)
    next where(repository_url: url) unless key

    direct = unscoped.where(repository_url: url)
      .or(unscoped.where('advisories.affected_repository_urls @> ARRAY[?]::varchar[]', key)).select(:id)
    nvd = NvdRepositoryLink.joins(:advisory).where(repository_url: key, advisories: {withdrawn_at: nil}).select(:advisory_id)
    where("advisories.id IN (#{direct.to_sql} UNION ALL #{nvd.to_sql})")
  }
  scope :source_kind, ->(source_kind) { joins(:source).where(sources: { kind: source_kind }) }
  scope :created_after, ->(created_at) { where('advisories.created_at > ?', created_at) }
  scope :updated_after, ->(updated_at) { where('advisories.updated_at > ?', updated_at) }

  scope :withdrawn, -> { where.not(withdrawn_at: nil) }
  scope :not_withdrawn, -> { where(withdrawn_at: nil) }

  before_save :set_repository_url
  before_save :set_blast_radius
  after_update :remove_stale_repository_packages, if: -> { saved_change_to_repository_url? && repository_url.blank? }
  after_commit :enqueue_package_sync
  after_commit :enqueue_related_packages_sync, on: [:create, :update]

  def to_s
    uuid
  end

  def to_param
    uuid
  end

  def self.git_repository_key(url)
    return unless url.is_a?(String) && url.present?
    return url unless url.match?(%r{\A(?:https?|git)://[^/?#]+/[^/?#]+/[^/?#]+/?\z}i)

    PatchIndex::Repository.normalize(url) || url
  end

  def withdrawn?
    withdrawn_at.present?
  end

  def all_affected_repository_urls
    urls = Array(affected_repository_urls)
    return urls if withdrawn?
    urls | nvd_repository_urls.map(&:repository_url).uniq.sort
  end

  def self.sorted_for_listing(sort, direction)
    columns = sort || (direction.present? ? 'created_at' : 'published_at')
    directions = direction.to_s.split(',').map(&:strip)
    orders = columns.split(',').map(&:strip).zip(directions).filter_map do |column, dir|
      next unless column_names.include?(column)

      [column, dir.to_s.downcase]
    end
    order_by_cve_scores(orders.to_h.presence || { 'published_at' => 'desc' }, listing: true)
  end

  def self.packages
    connection.select_all(<<~SQL).rows.map { |row| JSON.parse(row[0]) }
      SELECT DISTINCT jsonb_build_object(
        'ecosystem', package_element->>'ecosystem',
        'package_name', package_element->>'package_name'
      )::text as package
      FROM (
        SELECT jsonb_array_elements(packages) as package_element
        FROM (#{all.to_sql}) as scoped_advisories
      ) as package_elements
      ORDER BY package
    SQL
  end

  def self.ecosystems
    connection.select_values(<<~SQL)
      SELECT DISTINCT package_element->>'ecosystem' as ecosystem
      FROM (
        SELECT jsonb_array_elements(packages) as package_element
        FROM (#{all.to_sql}) as scoped_advisories
      ) as package_elements
      ORDER BY ecosystem
    SQL
  end

  def self.ecosystem_counts
    connection.select_all(<<~SQL).rows.map { |row| [row[0], row[1].to_i] }
      SELECT 
        package_element->>'ecosystem' as ecosystem,
        COUNT(*) as count
      FROM (
        SELECT jsonb_array_elements(packages) as package_element
        FROM (#{all.to_sql}) as scoped_advisories
      ) as package_elements
      GROUP BY package_element->>'ecosystem'
      ORDER BY count DESC
    SQL
  end

  def self.package_counts
    connection.select_all(<<~SQL).rows.map { |row| [JSON.parse(row[0]), row[1].to_i] }
      SELECT 
        jsonb_build_object(
          'ecosystem', package_element->>'ecosystem',
          'package_name', package_element->>'package_name'
        ) as package,
        COUNT(*) as count
      FROM (
        SELECT jsonb_array_elements(packages) as package_element
        FROM (#{all.to_sql}) as scoped_advisories
      ) as package_elements
      GROUP BY package_element->>'ecosystem', package_element->>'package_name'
      ORDER BY count DESC
    SQL
  end

  def self.related_advisory_ids(ecosystem)
    RelatedPackage.joins(:package).where(packages: { ecosystem: ecosystem.downcase }).select(:advisory_id)
  end

  # Advisory counts per package name within one ecosystem, counting each
  # advisory once per name. Related packages are included unless disabled.
  def self.ecosystem_package_counts(ecosystem, include_related: true)
    quoted_ecosystem = connection.quote(ecosystem.downcase)
    scoped = unscope(:order).select(:id, :packages)
    related_rows = if include_related
      <<~SQL
        UNION ALL
        SELECT packages.name, related_packages.advisory_id
        FROM related_packages
        INNER JOIN packages ON packages.id = related_packages.package_id
        WHERE packages.ecosystem = #{quoted_ecosystem}
          AND related_packages.advisory_id IN (#{unscope(:order).select(:id).to_sql})
      SQL
    end
    sql = <<~SQL
      SELECT package_name, COUNT(DISTINCT advisory_id) AS count
      FROM (
        SELECT package_element->>'package_name' AS package_name, scoped_advisories.id AS advisory_id
        FROM (#{scoped.to_sql}) AS scoped_advisories
        CROSS JOIN LATERAL jsonb_array_elements(scoped_advisories.packages) AS package_element
        WHERE package_element->>'ecosystem' = #{quoted_ecosystem}
        #{related_rows}
      ) AS package_rows
      GROUP BY package_name
      ORDER BY count DESC, package_name
    SQL
    connection.select_rows(sql).map { |name, count| [name, count.to_i] }
  end

  def self.repositories
    group(:repository_url).count
  end

  def ecosystems
    packages.map{|p| p['ecosystem'] }.uniq
  end

  def package_names
    packages.map{|p| p['package_name'] }.uniq
  end

  def self.affecting_version(ecosystem, package_name, version, package_uuid: nil)
    affecting_version_with_coverage(ecosystem, package_name, version, package_uuid: package_uuid).first
  end

  def self.affecting_version_with_coverage(ecosystem, package_name, version, package_uuid: nil)
    unless ecosystem.is_a?(String) && ecosystem.present? && package_name.is_a?(String) && package_name.present?
      raise InvalidVersionFilter, 'ecosystem and package_name are required when filtering by version'
    end
    unless valid_version_filter?(ecosystem, version)
      raise InvalidVersionFilter, 'version must be a single version number'
    end

    matching_ids = []
    evaluated = false
    for_package(ecosystem, package_name).select(:id, :packages).find_each do |advisory|
      evaluated ||= advisory.includes_package_identity?(ecosystem, package_name, package_uuid: package_uuid)
      matching_ids << advisory.id if advisory.affects_version?(ecosystem, package_name, version, package_uuid: package_uuid)
    end
    [where(id: matching_ids), evaluated ? 'evaluated' : 'none']
  end

  def includes_package_identity?(ecosystem, package_name, package_uuid: nil)
    packages.any? do |package|
      package_identity_matches?(package, ecosystem, package_name, package_uuid)
    end
  end

  def self.valid_version_filter?(ecosystem, version)
    return false unless version.is_a?(String) && version.length <= Vers::Version::MAX_LENGTH
    if ecosystem.casecmp?('freebsd')
      return version == version.strip && !version.include?('*') && Vers.valid?(version, 'freebsd')
    end

    pattern = SCHEMES.key?(ecosystem.downcase) ? /\A\d[0-9A-Za-z.+_!:~-]*\z/ : /\Av?\d[0-9A-Za-z.+_!-]*\z/
    version.match?(pattern)
  end

  def affects_version?(ecosystem, package_name, version, package_uuid: nil)
    packages.any? do |package|
      next false unless package_identity_matches?(package, ecosystem, package_name, package_uuid)

      next true if package['osv_versions']&.include?(version)

      candidate = ecosystem.casecmp?('freebsd') ? version : version.delete_prefix('v')
      Array(package['versions']).any? do |entry|
        range = entry['vulnerable_version_range']
        range.present? && version_satisfies_range?(candidate, range, ecosystem)
      end
    end
  end

  def package_identity_matches?(package, ecosystem, package_name, package_uuid)
    return false if package_uuid && package['uuid'] != package_uuid
    return false unless package['ecosystem'].to_s.casecmp?(ecosystem)

    Package.fold_name(ecosystem, package['package_name']) == Package.fold_name(ecosystem, package_name)
  end

  def version_numbers(package)
    # Try to find cached package record
    pkg = Package.find_by_identity(package['ecosystem'], package['package_name'])

    # If we have cached version numbers, use them
    if pkg && pkg.version_numbers.present?
      return pkg.version_numbers
    end

    # Otherwise fetch from API
    conn = EcosystemsFaradayClient.build
    resp = conn.get(Registry.package_versions_api_link_for(package))
    return [] unless resp.success?
    json = resp.body
    json.map{|v| v['number'] }
  end
  
  def dependent_packages_api_url(package)
    "https://packages.ecosyste.ms/api/v1/dependencies?ecosystem=#{package['ecosystem']}&package_name=#{package['package_name']}&per_page=1000"
  end

  def affected_versions(package, range)
    originals = version_numbers(package)
    version_map = build_version_map(originals, package['ecosystem'])

    version_map.select do |original, cleaned|
      version_satisfies_range?(cleaned, range, package['ecosystem'])
    end.keys
  end

  def affected_range_for(package)
    Array(package['versions']).filter_map { |v| v['vulnerable_version_range'] }.join(' || ')
  end

  def affected_versions_for_package(package)
    affected_versions(package, affected_range_for(package))
  end

  def total_affected_versions
    packages.map do |package|
      affected_versions_for_package(package).count
    end.sum
  end

  def latest_resolved_version(package, version_numbers, range)
    version_map = build_version_map(version_numbers, package['ecosystem'])

    matching_versions = version_map.select do |original, cleaned|
      version_satisfies_range?(cleaned, range, package['ecosystem'])
    end

    matching_versions.values.max
  end

  def affected_dependencies(package)
    vulns = affected_versions_for_package(package)
    version_numbers = version_numbers(package)

    # Check if we have a cached package record to potentially avoid API calls
    pkg = Package.find_by_identity(package['ecosystem'], package['package_name'])

    conn = EcosystemsFaradayClient.build
    resp = conn.get(dependent_packages_api_url(package)) # TODO pagination if headers next link is present
    return [] unless resp.success?
    json = resp.body
    json.select do |dep|
      resolved = latest_resolved_version(package, version_numbers, dep['requirements'])
      resolved && version_satisfies_range?(resolved, affected_range_for(package), package['ecosystem'])
    end
  end

  def affected_dependent_versions(package)
    affected_dependencies(package).map{|d| [d['package'], d['version']] }.uniq
  end

  def affected_dependent_packages(package)
    affected_dependencies(package).map{|d| d['package'] }.uniq
  end

  def all_affected_dependent_packages
    packages.map do |p|
      affected_dependent_packages(p)
    end.flatten.uniq.count
  end

  def all_affected_dependent_versions
    packages.map do |p|
      affected_dependent_versions(p)
    end.flatten(1).uniq.count
  end

  def set_repository_url
    new_url = repository_urls.first
    self.repository_url = new_url if repository_url != new_url
  end

  def repository_urls
    references.map.reject{|u| invalid_repository_urls.any?{|r| u.downcase.include?(r.downcase) }  }.map{|u| URLParser.try_all(u) }.compact.uniq
  end 

  def invalid_repository_urls
    [
      'github.com/advisories', 'github.io', 'gist.github.com', 'docs.github.com', 'github.com/dependabot', 'github.com/FriendsOfPHP/security-advisories',
      'github.com/pypa/advisory-database', 'github.com/rubysec/ruby-advisory-db', 'github.com/dotnet/announcements', 'github.com/aspnet/Announcements',
      'github.com/google/security-research', 'github.com/jacksongl/NPM-Vuln-PoC', 'github.com/rustsec/advisory-db', 'github.com/nodejs/security-wg',
      'github.com/jenkins-infra/update-center2'
    ]
  end

  # TODO store affected_dependent_packages_count and affected_dependent_versions_count in the database and sync on a regular basis

  def enqueue_package_sync
    packages.each do |package|
      PackageSyncWorker.perform_async(package['ecosystem'], package['package_name'])
    end
  end

  def update_from_import(attributes)
    removing_repository = repository_url.present? && attributes.key?(:repository_url) && attributes[:repository_url].blank?
    return update_columns(attributes) unless removing_repository

    transaction do
      remove_stale_repository_packages if update_columns(attributes)
    end
  end

  def related_package_inputs(url = repository_url, entries = packages)
    return if url.blank?

    [url, entries.to_set { |entry| [entry['ecosystem'].downcase, entry['package_name']] }]
  end

  def enqueue_related_packages_sync
    return if repository_url.blank?
    return unless saved_change_to_repository_url? || saved_change_to_packages?
    return if related_package_inputs == related_package_inputs(repository_url_before_last_save, packages_before_last_save)

    RelatedPackagesSyncWorker.perform_async(id)
  end

  def repository_package_listing
    Rails.cache.fetch(['repository_packages', repository_url], expires_in: 6.hours) do
      fetch_repository_packages
    end
  end

  def fetch_repository_packages
    conn = EcosystemsFaradayClient.build
    query = { repository_url: repository_url, sort: 'created_at', order: 'asc', compact: true, page: 1 }
    listing = []
    loop do
      response = conn.get('/api/v1/packages/lookup', query)
      unless response.success? && response.body.is_a?(Array)
        raise IOError, "Package lookup failed for #{repository_url} on page #{query[:page]} (HTTP #{response.status})"
      end

      response.body.each do |package|
        listing << package.slice('name', 'ecosystem').merge('fork' => package.dig('repo_metadata', 'fork'))
      end
      return listing unless response.headers['link'].to_s.match?(/;\s*rel="next"/i)

      query[:page] += 1
    end
  end

  def sync_related_packages(listing: nil, package_ids: {})
    return if repository_url.blank?
    lookup_url = repository_url
    api_packages = listing || repository_package_listing

    existing_pairs = packages.map { |p| [p['ecosystem'].downcase, p['package_name'].downcase.sub(%r{/v\d+\z}, '')] }.to_set
    advisory_package_names = packages.map { |p| p['package_name'] }
    advisory_ecosystems = packages.map { |p| p['ecosystem'] }
    repo_package_count = api_packages.size

    # Filter to only new/related packages (not already in advisory)
    filtered_api_packages = {}
    api_packages.each do |api_pkg|
      ecosystem = api_pkg['ecosystem']&.downcase
      name = api_pkg['name']
      next if ecosystem.blank? || name.blank?
      next if existing_pairs.include?([ecosystem, name.downcase.sub(%r{/v\d+\z}, '')])
      filtered_api_packages[Package.identity_key(ecosystem, name)] ||= api_pkg
    end

    missing = filtered_api_packages.keys.reject { |key| package_ids.key?(key) }
    if missing.any?
      package_ids.merge!(Package.find_or_create_all_by_identity(missing).transform_values(&:id))
    end

    # Build related package records in bulk
    now = Time.current
    related_records = filtered_api_packages.filter_map do |key, api_pkg|
      ecosystem = api_pkg['ecosystem'].downcase
      name = api_pkg['name']
      package_id = package_ids[key]
      next unless package_id

      name_match = RelatedPackage.compute_name_match(name, advisory_package_names, package_ecosystem: ecosystem)
      is_fork = api_pkg['fork'] == true
      match_kind = RelatedPackage.compute_match_kind(
        name_match: name_match, repo_fork: is_fork,
        package_ecosystem: ecosystem, advisory_ecosystems: advisory_ecosystems
      )

      {
        advisory_id: id,
        package_id: package_id,
        name_match: name_match,
        repo_fork: is_fork,
        match_kind: match_kind,
        repo_package_count: repo_package_count,
        created_at: now,
        updated_at: now
      }
    end

    with_lock do
      next unless repository_url == lookup_url

      cpe_ids = related_packages.where(match_kind: 'cpe').pluck(:package_id).to_set
      related_records.each { |row| row[:match_kind] = 'cpe' if cpe_ids.include?(row[:package_id]) }
      RelatedPackage.upsert_repository_links(related_records)
      remove_stale_repository_packages(related_records.pluck(:package_id))
    end
  end

  def remove_stale_repository_packages(keep_ids = [])
    stale = related_packages.where.not(package_id: keep_ids)
    stale.where("match_kind IS DISTINCT FROM 'cpe'").delete_all
    stale.where(match_kind: 'cpe').where.not(repo_package_count: nil)
      .update_all(name_match: false, repo_fork: nil, repo_package_count: nil)
  end

  def self.with_package_identities
    # Leave version lists and cached statistics in PostgreSQL.
    identities = <<~SQL
      (SELECT jsonb_agg(jsonb_build_object('ecosystem', entry->>'ecosystem', 'package_name', entry->>'package_name'))
       FROM jsonb_array_elements(advisories.packages) AS entry) AS packages
    SQL
    select(:id, :repository_url, Arel.sql(identities)).where("jsonb_array_length(packages) > 0")
  end

  def self.sync_all_packages
    seen = Set.new
    repositories = Set.new
    with_package_identities.find_each do |advisory|
      advisory.sync_packages(seen, repositories: repositories)
    end
  end

  def sync_packages(seen = Set.new, repositories: nil)
    if repository_url.present? && packages.any?
      if repositories
        RepositoryPackagesSyncWorker.perform_async(repository_url) if repositories.add?(repository_url)
      else
        RelatedPackagesSyncWorker.perform_async(id)
      end
    end
    packages.each do |package|
      ecosystem, name = package.values_at('ecosystem', 'package_name')
      next if ecosystem.blank? || name.blank?

      PackageSyncWorker.perform_async(ecosystem, name) if seen.add?(Package.identity_key(ecosystem, name))
    end
  end

  def package_records
    packages_with_records.filter_map(&:last)
  end

  def total_dependent_packages_count
    package_records.map(&:dependent_packages_count).compact.sum
  end

  def total_dependent_repos_count
    package_records.map(&:dependent_repos_count).compact.sum
  end

  def total_downloads
    package_records.map(&:downloads).sum
  end

  def calculate_blast_radius
    # take the most depended upon package in each ecosystem and sum the dependent repos count and multiply by the cvss score
    ecosystems.map do |ecosystem|
      packages = package_records.select{|p| p.ecosystem == ecosystem }
      package = packages.max_by{|p| p.dependent_repos_count || 0}
      if package && package.dependent_repos_count && package.dependent_repos_count > 0 && cvss_score
        Math.log10(package.dependent_repos_count) * cvss_score
      else
        1
      end
    end.sum
  end

  def set_blast_radius
    new_radius = calculate_blast_radius
    self.blast_radius = new_radius if blast_radius != new_radius
  end

  def update_blast_radius
    update_column(:blast_radius, calculate_blast_radius)
  end

  def osv_affected_details?
    Array(packages).any? { |package| package.key?('osv_affected') }
  end

  def cve
    identifiers.find{|id| id.start_with?('CVE-') }
  end

  def patch_identifiers
    [uuid, *identifiers].compact.uniq
  end

  def patch_occurrences
    PatchOccurrence.referencing(patch_identifiers)
  end

  # Downstream releases that repackage one of this advisory's packages, at any version.
  def downstream_releases
    packages.map { |package| package.values_at('ecosystem', 'package_name') }.uniq.reduce(PatchRelease.none) do |scope, (ecosystem, name)|
      scope.or(PatchRelease.repackaging(ecosystem, name))
    end
  end

  def affects_release?(release)
    release.upstream_version.present? &&
      affects_version?(release.upstream_ecosystem, release.upstream_package_name, release.registry_version)
  end

  MATCH_KIND_ORDER = %w[repo_fork likely_fork repackage cpe].freeze

  def self.for_package_or_cpe_match(ecosystem, name)
    direct = for_package(ecosystem, name).select(:id)
    packages = Package.for_identities([[ecosystem, name]])
    linked = RelatedPackage.joins(:advisory).merge(not_withdrawn)
      .where(match_kind: 'cpe', package_id: packages.select(:id)).select(:advisory_id)
    where("advisories.id IN (#{direct.to_sql} UNION ALL #{linked.to_sql})")
  end

  def classified_related_packages
    related_packages.where(match_kind: MATCH_KIND_ORDER).includes(:package).order(
      Arel.sql("CASE match_kind WHEN 'repo_fork' THEN 0 WHEN 'likely_fork' THEN 1 WHEN 'repackage' THEN 2 END")
    )
  end

  def unclassified_related_packages
    related_packages.where(match_kind: [nil, "unknown"]).includes(:package)
  end

  def related_advisories
    return Advisory.none unless cve
    Advisory.where("identifiers @> ARRAY[?]::varchar[]", cve).where.not(id: id)
  end

  def cache_related_advisories!
    summaries = related_advisories.map do |r|
      { 'uuid' => r.uuid, 'source_kind' => r.source_kind, 'url' => r.url }
    end
    update_column(:cached_related_advisories, summaries)
  end

  def ecosystems_repo_url
    return nil unless repository_url
    parsed = URLParser.try_all(repository_url)
    return nil unless parsed

    uri = URI.parse(parsed)
    host = uri.host
    path = uri.path.sub(/^\//, '').sub(/\.git$/, '')

    "https://repos.ecosyste.ms/hosts/#{host}/repositories/#{path}"
  rescue URI::InvalidURIError
    nil
  end

  def repository_full_name
    return nil unless repository_url
    parsed = URLParser.try_all(repository_url)
    return nil unless parsed

    uri = URI.parse(parsed)
    uri.path.sub(/^\//, '').sub(/\.git$/, '')
  rescue URI::InvalidURIError
    nil
  end

  def update_package_advisory_counts
    packages.each do |package|
      PackageSyncWorker.perform_async(package['ecosystem'], package['package_name'])
    end
  end

  def ping_packages_for_resync
    packages.each do |package|
      PackageSyncWorker.perform_async(package['ecosystem'], package['package_name'])
    end
  end

  def packages_with_records
    package_keys = packages.map { |p| [p['ecosystem'], p['package_name']] }

    pkg_records = Package.indexed_by_identity(package_keys)

    packages.map do |package|
      package_record = pkg_records[Package.identity_key(package['ecosystem'], package['package_name'])]
      [package, package_record]
    end
  end

  def cache_affected_versions!
    return if packages.blank?

    updated_packages = packages_with_records.map do |package, pkg|
      cached = {}

      if pkg&.version_numbers.present?
        cached['affected_versions'], cached['unaffected_versions'] =
          pkg.partition_versions(affected_range_for(package), package['osv_versions'])
      else
        cached['affected_versions'] = []
        cached['unaffected_versions'] = []
      end

      statistics = pkg&.advisory_statistics
      cached['statistics'] = statistics if statistics

      package.merge(cached)
    end

    update_column(:packages, updated_packages)
  end
end
