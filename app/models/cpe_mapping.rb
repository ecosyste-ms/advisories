class CpeMapping < ApplicationRecord
  class InvalidName < ArgumentError; end

  LITERAL = /(?:\\[[:punct:] ]|[a-z0-9._-])+/i
  PRODUCT_KEY = /\Acpe:2\.3:[aho*]:#{LITERAL}:#{LITERAL}(?=:)/i
  FIELD = /(?:\\[[:punct:] ]|[a-z0-9._*?-])+/i
  NAME = /\A(#{PRODUCT_KEY}):((?:#{FIELD}:){7}#{FIELD})\z/i
  TARGETS = { 'go' => 'go', 'node.js' => 'npm', 'nodejs' => 'npm', 'python' => 'pypi',
    'ruby' => 'rubygems', 'rust' => 'cargo', 'java' => 'maven', 'debian' => 'debian', 'ubuntu' => 'ubuntu' }.freeze

  def self.advisories_for(name)
    advisories_for_with_coverage(name).first
  end

  def self.advisories_for_with_coverage(name)
    match = NAME.match(name) if name.is_a?(String) && name.bytesize <= 2048
    raise InvalidName, 'Expected a CPE 2.3 formatted name with a vendor and product' unless match

    version, update, edition, language, sw_edition, target, hardware, other = match[2].scan(FIELD)
    unless [update, edition, language, sw_edition, hardware, other].all? { |field| %w[* -].include?(field) }
      raise InvalidName, 'CPE lookup cannot match this update, edition, language or hardware restriction'
    end
    ecosystem = TARGETS.fetch(target.downcase) { raise InvalidName, 'Unsupported CPE target software' } unless %w[* -].include?(target)
    unless version == '*'
      version = version.gsub(/\\(.)/, '\1')
      unless version.length <= Vers::Version::MAX_LENGTH && version.match?(/\Av?\d[0-9A-Za-z.+_!:~-]*\z/)
        raise InvalidName, 'CPE version must be a single version number or *'
      end
    end

    _, _, part, product = match[1].downcase.split(':', 4)
    parts = part == '*' ? %w[a h o *] : [part, '*']
    keys = parts.map { |candidate| "cpe:2.3:#{candidate}:#{product}" }
    purls = where(product_cpe: keys).pluck(:purls).flatten.uniq
    coverage = purls.any? ? 'evaluated' : 'none'
    scope = purls.reduce(Advisory.none) do |advisories, purl|
      advisories.or(advisories_for_purl(purl, version, ecosystem))
    end
    [scope, coverage]
  end

  def self.repository_key(url)
    match = %r{\A(?:https?|git)://(?:www\.)?gitlab\.com/([\w.-]+(?:/[\w.-]+)+)/?\z}i.match(url)
    return Advisory.git_repository_key(url) unless match
    path = match[1].downcase.delete_suffix('.git')
    return if path.split('/').any? { |segment| %w[. .. -].include?(segment) } || path.end_with?('/')
    "https://gitlab.com/#{path}"
  end

  def self.repository_from_purl(purl)
    repo = %r{\Apkg:(github|gitlab|bitbucket)/([\w.-]+(?:/[\w.-]+)+)\z}.match(purl)
    return unless repo
    return if repo[1] != 'gitlab' && repo[2].count('/') > 1
    host = repo[1] == 'bitbucket' ? 'bitbucket.org' : "#{repo[1]}.com"
    repository_key("https://#{host}/#{repo[2].downcase}")
  end

  def self.advisories_for_purl(purl, version, ecosystem)
    if (url = repository_from_purl(purl))
      return Advisory.none unless version == '*' && ecosystem.nil?
      return Advisory.repository_url(url).or(Advisory.where('LOWER(repository_url) = ?', url))
    end

    package = PurlParser.parse(purl)
    return Advisory.none unless package && (ecosystem.nil? || ecosystem == package[:ecosystem])
    name = package[:package_name]
    kind = package[:ecosystem]
    module_major = name[%r{(?:/v|\.v)(\d+)\z}, 1] if kind == 'go'
    if version == '*' && package[:version].nil?
      return Advisory.for_package(kind, name) unless kind == 'go' && module_major.nil?

      return Advisory.ecosystem('go').where(<<~SQL, "^#{Regexp.escape(name.downcase)}(/v([2-9]|[1-9][0-9]+))?$")
        EXISTS (SELECT 1 FROM jsonb_array_elements(packages) AS p WHERE p->>'ecosystem' = 'go'
                AND LOWER(p->>'package_name') ~ ?)
      SQL
    end
    return Advisory.none if package[:version] && version != '*' && version != package[:version]

    # An upstream version does not identify a Debian or Ubuntu package revision.
    return Advisory.none if ecosystem.nil? && (PurlParser::DEB_DISTRIBUTIONS.include?(kind) || kind == 'alpine')
    number = package[:version] || version
    major = number[/\Av?(\d+)/, 1]
    return Advisory.none if module_major && module_major != major
    scope = Advisory.affecting_version(kind, name, number)
    # Go modules can have a /vN import path starting at major version two.
    if kind == 'go' && major.to_i >= 2 && module_major.nil?
      scope = scope.or(Advisory.affecting_version(kind, "#{name}/v#{major}", number))
    end
    scope
  rescue Advisory::InvalidVersionFilter
    Advisory.none
  end
end
