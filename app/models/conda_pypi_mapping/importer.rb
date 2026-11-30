require 'zlib'

class CondaPypiMapping::Importer
  BASE = 'https://conda-mapping.prefix.dev/relations-v1'
  COLUMNS = %w[channel name version build archive_type sha256 pypi_name pypi_version].freeze

  def self.sync(http: PatchIndex::Http.new)
    CondaPypiMapping.connection_pool.with_connection do |db|
      lock = "hashtext('conda_pypi_mappings:sync')"
      raise IOError, 'Another Conda mapping sync is running' unless db.uncached { db.select_value("SELECT pg_try_advisory_lock(#{lock})") }
      begin
        db.execute('CREATE TEMP TABLE incoming_conda_mappings (LIKE conda_pypi_mappings)')
        names = Advisory.not_withdrawn.ecosystem('pypi').packages.filter_map do |package|
          name = package['package_name']
          CondaPypiMapping.normalize(name) if package['ecosystem'] == 'pypi' && name.present?
        end.to_set
        if names.any?
          CondaPypiMapping::CHANNELS.each { |channel| stage(db, http, channel, names) }
        end
        publish(db)
      ensure
        begin
          db.execute('DROP TABLE IF EXISTS pg_temp.incoming_conda_mappings')
        ensure
          db.uncached { db.select_value("SELECT pg_advisory_unlock(#{lock})") }
        end
      end
    end
  end

  def self.stage(db, http, channel, names)
    meta = http.json("#{BASE}/#{channel}/metadata.json")
    raise IOError, 'Unexpected Parselmouth channel or format' unless meta['channel'] == channel && meta['format_version'] == '1.0'
    expected = meta.fetch('total_relations')
    generation = URI.encode_www_form(generated_at: meta.fetch('generated_at'))
    count = 0
    Tempfile.create('conda-relations', binmode: true) do |file|
      http.download("#{BASE}/#{channel}/relations.jsonl.gz?#{generation}", file)
      file.rewind
      pg = db.raw_connection
      pg.copy_data("COPY incoming_conda_mappings (#{COLUMNS.join(', ')}) FROM STDIN", PG::TextEncoder::CopyRow.new) do
        Zlib::GzipReader.wrap(file) do |gzip|
          gzip.each_line do |line|
            row = JSON.parse(line)
            raise IOError, 'Unexpected channel in Conda relation' unless row.fetch('channel') == channel
            count += 1
            pypi_name = CondaPypiMapping.normalize(row.fetch('pypi_name'))
            pg.put_copy_data(attributes(channel, row, pypi_name)) if names.include?(pypi_name)
          end
        end
      end
    end
    raise IOError, "Incomplete Parselmouth feed for #{channel}: read #{count}, expected #{expected}" unless count.positive? && count == expected
  end

  def self.attributes(channel, row, pypi_name)
    filename = row.fetch('conda_filename')
    # For vendored Python distributions, conda_name can differ from the enclosing archive.
    parts = /\A(.+)-([^-]+)-([^-]+)\.(tar\.bz2|conda)\z/.match(filename)
    raise IOError, "Invalid Conda archive filename: #{filename}" unless parts
    sha = row.fetch('conda_hash')
    raise IOError, 'Invalid Conda artifact digest' unless /\A[0-9a-f]{64}\z/.match?(sha)
    [channel, parts[1], parts[2], parts[3], parts[4], sha, pypi_name, row.fetch('pypi_version')]
  end

  def self.publish(db)
    cols = COLUMNS.join(', ')
    db.execute('ANALYZE incoming_conda_mappings')
    CondaPypiMapping.transaction do
      db.execute(<<~SQL)
        DELETE FROM conda_pypi_mappings AS m WHERE NOT EXISTS (
          SELECT 1 FROM incoming_conda_mappings AS i
          WHERE (i.channel, i.sha256, i.pypi_name, i.pypi_version) = (m.channel, m.sha256, m.pypi_name, m.pypi_version)
            AND (i.name, i.version, i.build, i.archive_type) = (m.name, m.version, m.build, m.archive_type))
      SQL
      db.execute(<<~SQL)
        INSERT INTO conda_pypi_mappings (#{cols})
        SELECT #{cols} FROM incoming_conda_mappings
        ON CONFLICT (channel, sha256, pypi_name, pypi_version) DO NOTHING
      SQL
      CondaPypiMapping.count
    end
  end
end
