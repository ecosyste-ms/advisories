require 'rubygems/package'
require 'zlib'

module Sources
  class Gentoo < Base
    include DistributionFeed

    URL = 'https://security.gentoo.org/glsa'
    FEED = 'https://gitweb.gentoo.org/data/glsa.git/snapshot/glsa-master.tar.gz'
    SEVERITIES = { 'minimal' => 'LOW', 'low' => 'LOW', 'normal' => 'MEDIUM', 'medium' => 'MEDIUM', 'high' => 'HIGH' }.freeze

    def each_record(data)
      return enum_for(__method__, data) unless block_given?

      size = 0
      found = false
      Zlib::GzipReader.wrap(StringIO.new(data)) do |gzip|
        Gem::Package::TarReader.new(gzip).each do |file|
          size += file.size
          raise IOError, 'GLSA archive too large' if size > 128.megabytes
          next unless file.file? && file.full_name.match?(%r{/glsa-\d+-\d+\.xml\z})

          node = Nokogiri::XML(file.read) { |config| config.strict.nonet }.root
          raise IOError, 'Invalid GLSA document' unless node.name == 'glsa' && file.full_name.end_with?("/glsa-#{node['id']}.xml")

          packages = extract_packages(node)
          next if packages.empty?

          found = true
          uuid = "GLSA-#{node['id']}"
          refs = node.xpath('references/uri')
          cves = refs.flat_map { |ref| "#{ref.text} #{ref['link']}".upcase.scan(/\bCVE-\d{4}-\d+\b/) }
          yield({
            uuid: uuid, url: "#{URL}/#{node['id']}", source_kind: source.kind, origin: 'Gentoo',
            title: node.at_xpath('title').text.squish, description: node.at_xpath('synopsis')&.text&.squish,
            published_at: node.at_xpath('announced').text.strip, updated_at: node.at_xpath('revised').text.strip,
            severity: SEVERITIES[node.at_xpath('impact')&.[]('type')],
            identifiers: [uuid, *cves.uniq], references: refs.map { |ref| ref['link'] }.grep(%r{\Ahttps?://}).uniq,
            packages: packages
          })
        end
      end
      raise IOError, 'No Gentoo package advisories in archive' unless found
    end

    def extract_packages(node)
      groups = Hash.new { |hash, name| hash[name] = [] }
      node.xpath('affected/package').each do |package|
        safe = package.xpath('unaffected').map { |rule| constraint(rule) }
        package.xpath('vulnerable').each do |rule|
          bound = rule.text.strip
          fixed = bound if rule['range'] == 'lt' && safe.include?(">= #{bound}")
          exclusions = fixed ? safe - [">= #{bound}"] : safe
          range = [constraint(rule), *exclusions].join(' except ')
          entry = { vulnerable_version_range: range, first_patched_version: fixed }
          entry[:arch] = package['arch'] if package['arch'].present? && package['arch'] != '*'
          groups[package['name']] << entry
        end
      end
      package_entries(groups)
    end

    def constraint(rule)
      operator = rule['range']
      prefix = 'revision ' if operator.start_with?('r')
      "#{prefix}#{OPERATORS.fetch(operator.delete_prefix('r'))} #{rule.text.strip}"
    end
  end
end
