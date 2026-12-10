class Webjar
  MIRROR = 'https://maven-central.storage-download.googleapis.com/maven2/org/webjars/npm'

  def self.advisories_for(purl, &block)
    advisories_for_with_coverage(purl, &block).first
  end

  def self.advisories_for_with_coverage(purl)
    none = [Advisory.none, 'none']
    return none unless purl[:ecosystem] == 'maven' && purl[:namespace] == 'org.webjars.npm'
    return none unless purl[:subpath].blank? && [nil, {}, { 'type' => 'jar' }].include?(purl[:qualifiers])

    artifact = purl[:package_name].delete_prefix('org.webjars.npm:')
    return none unless artifact.match?(/\A[a-z0-9_-][a-z0-9_.-]*\z/i)
    return none unless purl[:version].to_s.match?(/\Av?\d[0-9A-Za-z.+_!-]*\z/)

    names = [artifact]
    scope, separator, name = artifact.partition('__')
    names << "@#{scope}/#{name}" if separator.present?
    return none unless names.any? { |candidate| Advisory.for_package('npm', candidate).exists? }

    release = Rails.cache.fetch(['webjar-npm', artifact, purl[:version]], expires_in: 1.day) do |_key, options|
      found = npm_release(artifact, purl[:version])
      options.expires_in = 5.minutes unless found
      found
    end
    return none unless release && names.include?(release.first)

    [Advisory.affecting_version('npm', *release), 'evaluated']
  rescue IOError, Faraday::Error, JSON::ParserError, Advisory::InvalidVersionFilter => error
    Rails.logger.warn "WebJar lookup for #{artifact}@#{purl[:version]}: #{error.message}"
    yield if block_given?
    none
  end

  def self.npm_release(artifact, version)
    Tempfile.create('webjar', binmode: true) do |file|
      response = Faraday.get("#{MIRROR}/#{artifact}/#{version}/#{artifact}-#{version}.jar") do |request|
        request.options.open_timeout = 2
        request.options.timeout = 5
        request.options.on_data = proc do |chunk, size, env|
          next unless env.success?
          raise IOError, 'JAR exceeds download limit' if size > 16.megabytes
          file.write(chunk)
        end
      end
      return if response.status == 404
      raise IOError, "mirror returned HTTP #{response.status}" unless response.success?

      file.flush
      manifest = "META-INF/resources/webjars/#{artifact}/#{version}/package.json"
      PatchIndex::ArchiveReader.open(file.path) do |archive|
        archive.each do |entry|
          next unless entry.regular? && entry.name == manifest
          package = JSON.parse(entry.read(256.kilobytes))
          if package.is_a?(Hash) && package['name'].is_a?(String) && package['version'].is_a?(String)
            return package.values_at('name', 'version')
          end
        end
      end
    end
    nil
  end
end
