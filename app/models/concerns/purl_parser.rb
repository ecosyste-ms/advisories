require 'purl'

class PurlParser
  ECOSYSTEM_MAPPING = {
    'npm' => 'npm',
    'pypi' => 'pypi', 
    'cran' => 'cran',
    'gem' => 'rubygems',
    'hackage' => 'hackage',
    'maven' => 'maven',
    'nuget' => 'nuget',
    'golang' => 'go',
    'go' => 'go',
    'julia' => 'julia',
    'cargo' => 'cargo',
    'opam' => 'opam'
  }.freeze
  # A deb PURL names its distribution in the namespace, which is the ecosystem here.
  DEB_DISTRIBUTIONS = %w[debian ubuntu].freeze

  def self.parse(purl_string)
    return nil if purl_string.blank?

    begin
      parsed = Purl.parse(purl_string)
      distribution = parsed.namespace&.downcase if parsed.type&.downcase == 'deb'
      ecosystem = DEB_DISTRIBUTIONS.include?(distribution) ? distribution : map_ecosystem(parsed.type)
      return nil if ecosystem.nil?
      separator = ecosystem == 'maven' ? ':' : '/'
      package_name = distribution ? parsed.name : [parsed.namespace.presence, parsed.name].compact.join(separator)

      result = {
        ecosystem: ecosystem,
        package_name: package_name,
        namespace: parsed.namespace,
        version: parsed.version,
        original_purl: purl_string
      }
      result[:uuid] = parsed.qualifiers['uuid'].downcase if ecosystem == 'julia' && parsed.qualifiers&.key?('uuid')
      result
    rescue => e
      Rails.logger.warn "Failed to parse PURL '#{purl_string}': #{e.message}"
      nil
    end
  end

  def self.map_ecosystem(purl_type)
    ECOSYSTEM_MAPPING[purl_type&.downcase]
  end

  def self.generate_purl(ecosystem:, package_name:, version: nil, namespace: nil)
    if DEB_DISTRIBUTIONS.include?(ecosystem&.downcase)
      purl_type = 'deb'
      namespace = ecosystem.downcase
    else
      purl_type = reverse_map_ecosystem(ecosystem)
    end
    return nil if purl_type.nil?

    begin
      Purl::PackageURL.new(
        type: purl_type,
        name: package_name,
        version: version,
        namespace: namespace
      ).to_s
    rescue => e
      Rails.logger.warn "Failed to generate PURL for #{ecosystem}/#{package_name}: #{e.message}"
      nil
    end
  end

  def self.reverse_map_ecosystem(ecosystem)
    ECOSYSTEM_MAPPING.invert[ecosystem&.downcase]
  end
end
