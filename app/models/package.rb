class Package < ApplicationRecord
  include VersionNormalization

  CASE_INSENSITIVE_ECOSYSTEMS = %w[npm nuget pypi packagist].freeze

  has_many :related_packages, dependent: :delete_all
  has_many :related_advisories, through: :related_packages, source: :advisory

  validates :ecosystem, presence: true
  validates :name, presence: true
  before_validation :normalize_identity, if: :identity_changed?
  validate :unique_identity, if: :identity_changed?

  scope :ecosystem, ->(ecosystem) { where(ecosystem: ecosystem) }
  scope :critical, -> { where(critical: true) }

  # PyPI treats runs of dots, hyphens and underscores as one hyphen (PEP 503).
  def self.fold_name_sql(expression)
    "regexp_replace(lower(#{expression}), '[-_.]+', '-', 'g')"
  end

  def self.fold_name(ecosystem, name)
    name = name.to_s.downcase
    ecosystem.to_s.casecmp?('pypi') ? name.gsub(/[-_.]+/, '-') : name
  end

  def self.identity_key(ecosystem, name)
    ecosystem = ecosystem.downcase
    [ecosystem, CASE_INSENSITIVE_ECOSYSTEMS.include?(ecosystem) ? fold_name(ecosystem, name) : name]
  end

  def self.for_identities(keys)
    keys.map { |ecosystem, name| identity_key(ecosystem, name) }.uniq.group_by(&:first).reduce(none) do |scope, (ecosystem, pairs)|
      names = pairs.map(&:last)
      matches = where(ecosystem: ecosystem)
      matches = if ecosystem == 'pypi'
        matches.where("#{fold_name_sql('name')} IN (?)", names)
      elsif CASE_INSENSITIVE_ECOSYSTEMS.include?(ecosystem)
        matches.where('LOWER(name) IN (?)', names)
      else
        matches.where(name: names)
      end
      scope.or(matches)
    end
  end

  def self.indexed_by_identity(keys)
    for_identities(keys).order(:id).each_with_object({}) do |package, result|
      result[identity_key(package.ecosystem, package.name)] ||= package
    end
  end

  def self.find_by_identity(ecosystem, name)
    indexed_by_identity([[ecosystem, name]]).values.first
  end

  def self.named(name)
    where(name: name).or(where(ecosystem: CASE_INSENSITIVE_ECOSYSTEMS).where('LOWER(name) = ?', name.downcase))
  end

  def self.find_or_create_all_by_identity(keys)
    if keys.any? { |ecosystem, name| ecosystem.blank? || name.blank? }
      raise ArgumentError, 'ecosystem and name must be present'
    end
    keys = keys.map { |ecosystem, name| identity_key(ecosystem, name) }.uniq
    existing = indexed_by_identity(keys)
    missing = keys - existing.keys
    return existing if missing.empty?

    now = Time.current
    insert_all(missing.map { |ecosystem, name| { ecosystem: ecosystem, name: name, created_at: now, updated_at: now } })
    indexed_by_identity(keys)
  end

  def self.find_or_create_by_identity(ecosystem, name)
    find_or_create_all_by_identity([[ecosystem, name]]).fetch(identity_key(ecosystem, name))
  end

  def identity_changed?
    new_record? || will_save_change_to_ecosystem? || will_save_change_to_name?
  end

  def normalize_identity
    return if ecosystem.blank? || name.blank?
    self.ecosystem = ecosystem.downcase
    self.name = name.downcase if CASE_INSENSITIVE_ECOSYSTEMS.include?(ecosystem)
  end

  # Stores the registry's spelling when it names this package and no other row has that identity.
  def adopt_registry_name(registry_name)
    return unless registry_name.is_a?(String) && registry_name.present? && registry_name != name
    key = self.class.identity_key(ecosystem, registry_name)
    return unless key == self.class.identity_key(ecosystem, name)
    return if self.class.for_identities([key]).where.not(id: id).exists?
    self.name = registry_name
  end

  # Keeps one row for each group of PyPI names that fold to the same package.
  def self.merge_pypi_duplicates
    folded = fold_name_sql('name')
    keys = where(ecosystem: 'pypi').group(Arel.sql(folded)).having('COUNT(*) > 1').pluck(Arel.sql(folded))
    keys.each do |key|
      rows = where(ecosystem: 'pypi').where("#{folded} = ?", key).order(:id).to_a
      keeper = rows.find(&:last_synced_at) || rows.first
      others = rows - [keeper]
      transaction do
        others.each do |other|
          kept_advisories = RelatedPackage.where(package_id: keeper.id).select(:advisory_id)
          RelatedPackage.where(package_id: other.id).where.not(advisory_id: kept_advisories).update_all(package_id: keeper.id)
          cpe_advisories = RelatedPackage.where(package_id: other.id, match_kind: 'cpe').select(:advisory_id)
          RelatedPackage.where(package_id: keeper.id, advisory_id: cpe_advisories).update_all(match_kind: 'cpe')
          RelatedPackage.where(package_id: other.id).delete_all
          other.delete
        end
      end
      keeper.update_columns(package_etag: nil)
      keeper.sync
      Advisory.for_package(keeper.ecosystem, keeper.name).find_each(&:cache_affected_versions!)
      yield keeper, others if block_given?
    end
    keys.size
  end

  def unique_identity
    return if ecosystem.blank? || name.blank?
    errors.add(:name, :taken) if self.class.for_identities([[ecosystem, name]]).where.not(id: id).exists?
  end

  def registry
    @registry = Registry.find_by_ecosystem(ecosystem)
  end

  def packages_url
    "https://packages.ecosyste.ms#{escaped_registry_package_path}"
  end

  def packages_api_url
    "https://packages.ecosyste.ms/api/v1#{escaped_registry_package_path}"
  end

  def ping_url
    "#{packages_api_url}/ping"
  end

  def sync_async
    PackageSyncWorker.perform_async(ecosystem, name)
  end

  def ping_for_resync
    return if registry.nil?
    conn = EcosystemsFaradayClient.build
    conn.get(ping_url)
  rescue => e
    Rails.logger.warn "Failed to ping #{ping_url}: #{e.message}"
  end

  def sync(update_count: true)
    if registry.nil?
      Rails.logger.warn "[PackageSync] No registry for #{ecosystem}/#{name}"
      return
    end

    # Fetch package data with conditional request using ETag
    package_response = EcosystemsFaradayClient.conditional_get(
      "/api/v1#{escaped_registry_package_path}",
      package_etag
    )

    # Only update if data has changed (not a 304 response)
    if package_response[:success] && !package_response[:not_modified]
      json = package_response[:body]

      adopt_registry_name(json['name'])
      self.last_synced_at = Time.now
      self.dependent_packages_count = json['dependent_packages_count']
      self.dependent_repos_count = json['dependent_repos_count']
      self.downloads = json['downloads']
      self.downloads_period = json['downloads_period']
      self.latest_release_number = json['latest_release_number']
      self.repository_url = json['repository_url']
      self.description = json['description']
      self.registry_url = json['registry_url']
      self.versions_count = json['versions_count']
      self.critical = json['critical'] || false
      self.repo_metadata = json['repo_metadata']
      self.owner = extract_owner
      self.package_etag = package_response[:etag]
      save
    elsif package_response[:not_modified]
      # Data hasn't changed, just update last_synced_at
      update_column(:last_synced_at, Time.now)
    else
      Rails.logger.warn "[PackageSync] Failed to fetch #{ecosystem}/#{name}: HTTP #{package_response[:status]}"
    end

    return nil unless package_response[:success]

    # Fetch version numbers with conditional request using ETag
    versions_response = EcosystemsFaradayClient.conditional_get(
      "/api/v1#{escaped_registry_package_path}/version_numbers",
      versions_etag
    )

    if versions_response[:success] && !versions_response[:not_modified]
      self.version_numbers = versions_response[:body]
      self.versions_etag = versions_response[:etag]
      save
    end

    update_advisories_count if update_count
  end

  def advisory_statistics
    slice('dependent_packages_count', 'dependent_repos_count', 'downloads', 'downloads_period') if last_synced_at
  end

  def advisories
    Advisory.for_package(ecosystem, name)
  end

  def partition_versions(range, listed = nil)
    explicit = Array(listed).to_set
    affected, original_fixed = build_version_map(version_numbers, ecosystem).partition do |original, cleaned|
      explicit.include?(original) || (range.present? && version_satisfies_range?(cleaned, range, ecosystem))
    end.map { |entries| entries.map(&:first) }
    # A hyphen marks a pre-release in a registry version, and the revision in a distribution one.
    original_fixed = original_fixed.reject { |v| Vers.prerelease?(v, 'pub') } if ecosystem == 'julia'
    original_fixed = original_fixed.reject { |v| v.include?('-') } unless SCHEMES.key?(ecosystem)

    [sort_versions_with_originals(affected), sort_versions_with_originals(original_fixed)]
  end

  def affected_versions(range)
    partition_versions(range).first
  end

  def fixed_versions(range)
    partition_versions(range).last
  end

  def sort_versions(versions)
    versions.sort_by do |v|
      # Split version by dots
      parts = v.split('.')

      # Normalize to have consistent structure for comparison
      normalized_parts = []
      4.times do |i|
        part = parts[i] || '0'

        # Split each part into numeric and non-numeric segments
        segments = part.split(/(\d+)/).reject(&:empty?)

        part_comparison = []
        segments.each do |segment|
          if segment.match?(/^\d+$/)
            part_comparison << [0, segment.to_i] # Numbers sort first
          else
            part_comparison << [1, segment] # Strings sort after numbers
          end
        end

        # If no segments (empty part), treat as [0, 0]
        part_comparison = [[0, 0]] if part_comparison.empty?

        normalized_parts << part_comparison
      end

      normalized_parts
    end
  end

  def sort_versions_with_originals(versions)
    if (scheme = SCHEMES[ecosystem])
      return build_version_map(versions, ecosystem).sort { |(_, a), (_, b)| Vers.compare_with_scheme(a, b, scheme) }.map(&:first)
    end

    cleaned = build_version_map(versions, ecosystem)
    rank = sort_versions(cleaned.values.uniq).each_with_index.to_h
    cleaned.keys.sort_by { |original| rank[cleaned[original]] }
  end

  def update_advisories_count(count = advisories.count)
    update_column(:advisories_count, count) if advisories_count != count
  end

  def refresh_advisories(versions_changed:)
    statistics = advisory_statistics
    return update_advisories_count unless versions_changed || statistics

    ids = versions_changed ? Arel.sql('array_agg(id)') : stale_advisory_ids_sql(statistics)
    count, refresh_ids = advisories.pick(Arel.sql('count(*)'), ids)
    update_advisories_count(count)
    Array(refresh_ids).each do |id|
      Advisory.transaction do
        Advisory.lock.find_by(id: id)&.cache_affected_versions!
      end
    end
  end

  def stale_advisory_ids_sql(statistics)
    kind, key = Package.identity_key(ecosystem, name)
    entry_name = "entry->>'package_name'"
    if kind == 'pypi'
      entry_name = Package.fold_name_sql(entry_name)
    elsif CASE_INSENSITIVE_ECOSYSTEMS.include?(kind)
      entry_name = "lower(#{entry_name})"
    end

    Arel.sql(<<~SQL, kind, key, statistics.to_json)
      array_agg(id) FILTER (WHERE EXISTS (
        SELECT 1 FROM jsonb_array_elements(advisories.packages) AS entry
        WHERE lower(entry->>'ecosystem') = ? AND #{entry_name} = ?
          AND entry->'statistics' IS DISTINCT FROM ?::jsonb
      ))
    SQL
  end

  def purl
    PurlParser.generate_purl(
      ecosystem: ecosystem,
      package_name: name
    )
  end

  def escaped_registry_package_path
    "/registries/#{URI.encode_www_form_component(registry.name)}/packages/#{URI.encode_www_form_component(name)}"
  end

  def extract_owner
    repository_url.to_s.split('/')[3] if repository_url.present?
  end

  def owner_url
    repository_url.to_s.split('/')[0..3].join('/') if repository_url.present?
  end

  def repository_host
    return nil unless repository_url.present?
    URI.parse(repository_url).host
  rescue URI::InvalidURIError
    nil
  end

  def registry_name
    return nil unless registry_url.present?
    registry&.name || URI.parse(registry_url).host
  rescue URI::InvalidURIError
    nil
  end
end
