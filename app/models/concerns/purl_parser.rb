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
    'opam' => 'opam',
    'composer' => 'packagist',
    'hex' => 'hex',
    'pub' => 'pub',
    'githubactions' => 'actions',
    'swift' => 'swift'
  }.freeze
  # A deb PURL names its distribution in the namespace, which is the ecosystem here.
  DEB_DISTRIBUTIONS = %w[debian ubuntu].freeze

  def self.parse(purl_string)
    return nil if purl_string.blank?

    begin
      parsed = Purl.parse(purl_string)
      distribution = case parsed.type
      when 'deb'
        parsed.namespace.downcase if DEB_DISTRIBUTIONS.include?(parsed.namespace&.downcase)
      when 'apk'
        return unless parsed.namespace == 'alpine'
        release = parsed.qualifiers&.fetch('distro', nil)
        return if release && !release.match?(/\A(?:alpine-)?v?#{Regexp.escape(Registry::ALPINE_RELEASE)}(?:\.\d+)?\z/)
        'alpine'
      end
      ecosystem = distribution || map_ecosystem(parsed.type)
      return nil if ecosystem.nil?
      separator = ecosystem == 'maven' ? ':' : '/'
      package_name = distribution ? parsed.name : [parsed.namespace.presence, parsed.name].compact.join(separator)

      result = {
        ecosystem: ecosystem,
        package_name: package_name,
        namespace: parsed.namespace,
        qualifiers: parsed.qualifiers,
        subpath: parsed.subpath,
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
    if ecosystem == 'alpine' || DEB_DISTRIBUTIONS.include?(ecosystem&.downcase)
      purl = Purl::PackageURL.new(
        type: ecosystem == 'alpine' ? 'apk' : 'deb',
        namespace: ecosystem.downcase,
        name: package_name,
        version: version
      )
    else
      if namespace.present?
        separator = ecosystem.to_s.casecmp?('maven') ? ':' : '/'
        package_name = "#{namespace}#{separator}#{package_name}"
      end
      purl = Purl.from_ecosystem(ecosystem, package_name, version: version)
    end
    purl.to_s
  rescue Purl::InvalidTypeError
    nil
  rescue => e
    Rails.logger.warn "Failed to generate PURL for #{ecosystem}/#{package_name}: #{e.message}"
    nil
  end
end
