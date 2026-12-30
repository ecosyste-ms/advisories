module Sources
  class Freebsd < Base
    include DistributionFeed

    URL = 'https://www.vuxml.org/freebsd/'
    FEED = "#{URL}vuln.xml"

    def each_record(data)
      return enum_for(__method__, data) unless block_given?

      document = Nokogiri::XML(data) { |config| config.strict.nonet }.remove_namespaces!
      raise IOError, 'Invalid VuXML feed' unless document.at_xpath('/vuxml/vuln')

      document.xpath('/vuxml/vuln').each do |node|
        id = node['vid']
        uuid = "FreeBSD-#{id}"
        if node.at_xpath('cancelled')
          now = Time.current
          yield({ uuid: uuid, withdrawn_at: now, updated_at: now })
          next
        end

        packages = extract_packages(node)
        next if packages.empty?

        published = node.at_xpath('dates/entry').text.strip
        yield({
          uuid: uuid, url: "#{URL}#{id}.html", source_kind: source.kind, origin: 'FreeBSD',
          title: node.at_xpath('topic').text.squish, description: node.at_xpath('description')&.text&.squish,
          published_at: published, updated_at: node.at_xpath('dates/modified')&.text&.strip || published,
          withdrawn_at: nil, packages: packages,
          identifiers: [uuid, *node.xpath('references/cvename').map { |ref| ref.text.strip.upcase }].uniq,
          references: node.xpath('references/url').map { |ref| ref.text.strip }.grep(%r{\Ahttps?://}).uniq
        })
      end
    end

    def extract_packages(node)
      groups = Hash.new { |hash, name| hash[name] = [] }
      node.xpath('affects/package').each do |package|
        versions = package.xpath('range').map do |range|
          bounds = range.element_children.map { |bound| "#{OPERATORS.fetch(bound.name)} #{bound.text.strip}" }
          { vulnerable_version_range: bounds.join(', '), first_patched_version: range.at_xpath('lt')&.text&.strip }
        end
        package.xpath('name').each do |entry|
          name = entry.text.strip
          next if %w[FreeBSD FreeBSD-kernel].include?(name)
          groups[name].concat(versions)
        end
      end
      package_entries(groups)
    end
  end
end
