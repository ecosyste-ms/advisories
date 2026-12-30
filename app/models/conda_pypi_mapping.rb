class CondaPypiMapping < ApplicationRecord
  CHANNELS = %w[conda-forge bioconda pytorch].freeze

  def self.advisories_for(value)
    advisories_for_with_coverage(value).first
  end

  def self.advisories_for_with_coverage(value)
    purl = Purl.parse(value)
    qualifiers = purl.qualifiers || {}
    if purl.namespace.present? || purl.subpath.present? || (qualifiers.keys - %w[channel build]).any?
      raise Advisory::InvalidVersionFilter, 'Conda lookup supports channel and build qualifiers'
    end
    channel = qualifiers['channel']
    raise Advisory::InvalidVersionFilter, 'A Conda channel is required' if channel.blank?
    unless CHANNELS.include?(channel)
      raise Advisory::InvalidVersionFilter, "Conda lookup supports the #{CHANNELS.to_sentence} channels"
    end
    mappings = where(channel: channel, name: purl.name)
    mappings = mappings.where(version: purl.version) if purl.version
    mappings = mappings.where('builds IS NULL OR ? = ANY(builds)', qualifiers['build']) if qualifiers['build']
    pairs = mappings.distinct.pluck(:pypi_name, :pypi_version)
    coverage = pairs.empty? ? 'none' : 'evaluated'
    versions = pairs.group_by(&:first).transform_values { |rows| rows.map(&:last) }
    names = versions.keys
    return [Advisory.none, coverage] if names.empty?
    # PyPI treats runs of dots, hyphens and underscores as equivalent.
    candidates = Advisory.not_withdrawn.ecosystem('pypi').where(<<~SQL, names)
      EXISTS (SELECT 1 FROM jsonb_array_elements(packages) AS p WHERE p->>'ecosystem' = 'pypi'
        AND regexp_replace(lower(p->>'package_name'), '[-_.]+', '-', 'g') IN (?))
    SQL
    return [candidates, coverage] unless purl.version || qualifiers['build']

    ids = []
    candidates.select(:id, :packages).find_each do |advisory|
      affected = advisory.packages.any? do |package|
        next unless package['ecosystem'] == 'pypi'
        name = package['package_name']
        versions[normalize(name)]&.any? { |version| advisory.affects_version?('pypi', name, version) }
      end
      ids << advisory.id if affected
    end
    [Advisory.where(id: ids), coverage]
  rescue Purl::Error => e
    raise Advisory::InvalidVersionFilter, e.message
  end

  def self.normalize(name)
    name.downcase.gsub(/[-_.]+/, '-')
  end
end
