class CondaPypiMapping < ApplicationRecord
  CHANNELS = %w[conda-forge bioconda pytorch].freeze

  def self.advisories_for(value)
    purl = Purl.parse(value)
    qualifiers = purl.qualifiers || {}
    if purl.namespace.present? || purl.subpath.present? || (qualifiers.keys - %w[channel build type checksum]).any?
      raise Advisory::InvalidVersionFilter, 'Conda lookup supports channel, build, type and sha256 checksum qualifiers'
    end
    channel = qualifiers['channel']
    raise Advisory::InvalidVersionFilter, 'A Conda channel is required' if channel.blank?
    mappings = where(channel: channel, name: purl.name)
    mappings = mappings.where(version: purl.version) if purl.version
    mappings = mappings.where(build: qualifiers['build']) if qualifiers['build']
    mappings = mappings.where(archive_type: qualifiers['type']) if qualifiers['type']
    if qualifiers['checksum']
      sha = qualifiers['checksum'][/\Asha256:([0-9a-f]{64})\z/i, 1]
      raise Advisory::InvalidVersionFilter, 'Expected a sha256 checksum' unless sha
      mappings = mappings.where(sha256: sha.downcase)
    end
    names = mappings.distinct.pluck(:pypi_name)
    return Advisory.none if names.empty?
    # PyPI treats runs of dots, hyphens and underscores as equivalent.
    candidates = Advisory.not_withdrawn.ecosystem('pypi').where(<<~SQL, names)
      EXISTS (SELECT 1 FROM jsonb_array_elements(packages) AS p WHERE p->>'ecosystem' = 'pypi'
        AND regexp_replace(lower(p->>'package_name'), '[-_.]+', '-', 'g') IN (?))
    SQL
    return candidates unless purl.version || qualifiers['checksum'] || qualifiers['build']

    versions = mappings.distinct.pluck(:pypi_name, :pypi_version).group_by(&:first).transform_values { |pairs| pairs.map(&:last) }
    ids = []
    candidates.select(:id, :packages).find_each do |advisory|
      affected = advisory.packages.any? do |package|
        next unless package['ecosystem'] == 'pypi'
        name = package['package_name']
        versions[normalize(name)]&.any? { |version| advisory.affects_version?('pypi', name, version) }
      end
      ids << advisory.id if affected
    end
    Advisory.where(id: ids)
  rescue Purl::Error => e
    raise Advisory::InvalidVersionFilter, e.message
  end

  def self.normalize(name)
    name.downcase.gsub(/[-_.]+/, '-')
  end
end
