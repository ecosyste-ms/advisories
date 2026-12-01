require 'zlib'

class CondaPypiMapping::Importer
  BASE = 'https://conda-mapping.prefix.dev/relations-v1'

  def self.sync(http: PatchIndex::Http.new)
    CondaPypiMapping.connection_pool.with_connection do |db|
      lock = "hashtext('conda_pypi_mappings:sync')"
      raise IOError, 'Another Conda mapping sync is running' unless db.uncached { db.select_value("SELECT pg_try_advisory_lock(#{lock})") }
      begin
        names = Advisory.not_withdrawn.ecosystem('pypi').packages.filter_map do |package|
          name = package['package_name']
          CondaPypiMapping.normalize(name) if package['ecosystem'] == 'pypi' && name.present?
        end.to_set
        mappings = []
        if names.any?
          CondaPypiMapping::CHANNELS.each { |channel| mappings.concat(read_channel(http, channel, names)) }
        end
        CondaPypiMapping.transaction do
          CondaPypiMapping.delete_all
          mappings.each_slice(500) { |batch| CondaPypiMapping.insert_all!(batch, returning: false) }
        end
        mappings.size
      ensure
        db.uncached { db.select_value("SELECT pg_advisory_unlock(#{lock})") }
      end
    end
  end

  def self.read_channel(http, channel, names)
    meta = http.json("#{BASE}/#{channel}/metadata.json")
    raise IOError, 'Unexpected Parselmouth channel or format' unless meta['channel'] == channel && meta['format_version'] == '1.0'
    generation = URI.encode_www_form(generated_at: meta.fetch('generated_at'))
    releases = {}
    Tempfile.create('conda-relations', binmode: true) do |file|
      http.download("#{BASE}/#{channel}/relations.jsonl.gz?#{generation}", file)
      file.flush
      count = 0
      Zlib::GzipReader.open(file.path) do |gzip|
        gzip.each_line do |line|
          row = JSON.parse(line)
          raise IOError, 'Unexpected channel in Conda relation' unless row.fetch('channel') == channel
          count += 1
          pypi_name = CondaPypiMapping.normalize(row.fetch('pypi_name'))
          next unless names.include?(pypi_name)
          name, version, build = archive_parts(row)
          builds = releases[[name, version]] ||= {}
          (builds[build] ||= Set.new) << [pypi_name, row.fetch('pypi_version')]
        end
      end
      expected = meta.fetch('total_relations')
      raise IOError, "Incomplete Parselmouth feed for #{channel}: read #{count}, expected #{expected}" unless count.positive? && count == expected

      # A sibling build can contain only distributions without advisories.
      Zlib::GzipReader.open(file.path) do |gzip|
        gzip.each_line do |line|
          name, version, build = archive_parts(JSON.parse(line))
          builds = releases[[name, version]]
          builds[build] ||= Set.new if builds
        end
      end
    end
    releases.flat_map do |(name, version), builds|
      targets = Hash.new { |hash, target| hash[target] = [] }
      builds.each { |build, packages| packages.each { |target| targets[target] << build } }
      targets.map do |(pypi_name, pypi_version), matching_builds|
        { channel: channel, name: name, version: version, pypi_name: pypi_name, pypi_version: pypi_version,
          builds: matching_builds.size == builds.size ? nil : matching_builds.sort }
      end
    end
  end

  def self.archive_parts(row)
    # For vendored Python distributions, conda_name can differ from the enclosing archive.
    filename = row.fetch('conda_filename')
    match = /\A(.+)-([^-]+)-([^-]+)\.(?:tar\.bz2|conda)\z/.match(filename)
    raise IOError, "Invalid Conda archive filename: #{filename}" unless match
    match.captures
  end
end
