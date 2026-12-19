class GenericPurlLookup
  class InvalidPurl < ArgumentError; end

  NUMERIC_RELEASE = /\A(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))*\z/
  BOUNDS = {
    'versionStartIncluding' => :>=, 'versionStartExcluding' => :>,
    'versionEndIncluding' => :<=, 'versionEndExcluding' => :<
  }.freeze

  def self.lookup(value)
    lookup_with_coverage(value).first
  end

  def self.lookup_with_coverage(value)
    coverage = 'none'
    purl = Purl.parse(value)
    qualifiers = purl.qualifiers || {}
    if purl.subpath || (qualifiers.keys - ['vcs_url']).any?
      raise InvalidPurl, 'Unsupported generic PURL qualifier or subpath'
    end
    explicit_repository = repository_url(qualifiers.fetch('vcs_url')) if qualifiers.key?('vcs_url')
    project = [purl.namespace, purl.name].compact.join('/')
    generated = CpeMapping::Repology.generated.select { |_key, row| row.fetch('project') == project }
    mappings = CpeMapping::Repology.confirmed_repositories(generated)
    if explicit_repository
      repository = explicit_repository
      mappings.select! { |_product, url| url == repository }
      coverage = 'evaluated' if mappings.any?
    else
      urls = mappings.values.uniq
      return [Advisory.none, coverage] unless urls.one?
      repository = urls.first
      coverage = 'evaluated'
    end
    unless purl.version
      advisories = Advisory.repository_url(repository)
      coverage = 'evaluated' if coverage != 'evaluated' && advisories.exists?
      return [advisories, coverage]
    end
    version = purl.version
    unless version.bytesize <= Vers::Version::MAX_LENGTH && version.match?(/\A[[:alnum:]][[:alnum:].+_~-]*\z/)
      raise InvalidPurl, 'Expected a single upstream release version'
    end

    # A Repology project can group sibling products in the same repository.
    by_name = mappings.keys.group_by { |product| product.scan(CpeMapping::LITERAL).last }
    products = by_name.one? ? mappings.keys : by_name.fetch(purl.name, [])
    ids = []
    NvdRepositoryLink.where(product_cpe: products, repository_url: repository).find_each do |link|
      ids << link.advisory_id if link.configurations.any? { |config| matches?(config, link.product_cpe, version) }
    end
    scope = Advisory.not_withdrawn.where(id: ids)
    keys = if explicit_repository
      PurlParser::ECOSYSTEM_MAPPING.values.uniq.map { |ecosystem| [ecosystem, project] }
    else
      registry_keys(products, project)
    end
    result = Package.for_identities(keys).reduce(scope) do |advisories, package|
      next advisories unless CpeMapping.repository_key(package.repository_url) == repository
      next advisories unless package.version_numbers.is_a?(Array) && package.version_numbers.include?(version)
      coverage = 'evaluated' if Advisory.not_withdrawn.for_package(package.ecosystem, package.name).exists?
      advisories.or(Advisory.not_withdrawn.affecting_version(package.ecosystem, package.name, version))
    rescue Advisory::InvalidVersionFilter
      advisories
    end
    [result, coverage]
  rescue Purl::Error => e
    raise InvalidPurl, e.message
  end

  def self.registry_keys(products, name)
    CpeMapping.where(product_cpe: products).pluck(:purls).flatten.uniq.filter_map do |purl|
      package = PurlParser.parse(purl)
      next unless package && package[:package_name] == name && package[:version].nil?
      next if PurlParser::DEB_DISTRIBUTIONS.include?(package[:ecosystem]) || purl.include?('?') || purl.include?('#')
      [package[:ecosystem], name]
    end
  end

  def self.repository_url(value)
    url = value.delete_prefix('git+')
    unless %r{\A(?:https?|git)://[\w.-]+/[\w.-]+(?:/[\w.-]+)+/?\z}i.match?(url) &&
        url.split('/').none? { |part| %w[. .. -].include?(part) }
      raise InvalidPurl, 'Expected a repository root in vcs_url'
    end
    CpeMapping.repository_key(url)
  end

  def self.matches?(config, product, version)
    return false if config['negate']
    nodes = config.fetch('nodes')
    return false if nodes.empty?
    evaluate(nodes, config.fetch('operator', 'OR')) do |node|
      !node['negate'] && evaluate(node.fetch('cpeMatch'), node.fetch('operator', 'OR')) do |criteria|
        release_matches?(criteria, product, version)
      end
    end
  end

  def self.evaluate(terms, operator, &match)
    return false if terms.empty?
    case operator
    when 'OR' then terms.any?(&match)
    when 'AND' then terms.all?(&match)
    else false
    end
  end

  def self.release_matches?(match, product, version)
    return false unless match['vulnerable'] == true
    prefix = product + ':'
    criteria = match.fetch('criteria')
    return false unless criteria.downcase.start_with?(prefix)
    release, *restrictions = criteria[prefix.size..].split(':', -1)
    literal = release.gsub(/\\(.)/, '\\1')
    return false unless restrictions == Array.new(7, '*') && (release == '*' || literal == version)
    bounds = match.slice(*BOUNDS.keys)
    return literal == version if bounds.empty?
    return false unless NUMERIC_RELEASE.match?(version) && bounds.values.all? { |v| NUMERIC_RELEASE.match?(v) }
    number = Gem::Version.new(version)
    bounds.all? { |field, bound| number.public_send(BOUNDS.fetch(field), Gem::Version.new(bound)) }
  end
end
