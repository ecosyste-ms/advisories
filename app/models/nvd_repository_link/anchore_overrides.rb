class NvdRepositoryLink::AnchoreOverrides
  URL = 'https://codeload.github.com/anchore/nvd-data-overrides/zip/refs/heads/main'
  MEMBER = %r{\Anvd-data-overrides-main/data/\d{4}/(CVE-\d{4}-\d{4,})\.json\z}

  def self.load(http, ids)
    overrides = {}
    found_records = false
    Tempfile.create('anchore-overrides', binmode: true) do |file|
      http.download(URL, file)
      file.flush
      PatchIndex::ArchiveReader.open(file.path) do |archive|
        archive.each do |entry|
          id = entry.name[MEMBER, 1]
          next unless id && entry.regular?
          found_records = true
          next unless ids.include?(id)

          record = JSON.parse(entry.read(1.megabyte))
          raise IOError, "Mismatched Anchore record for #{id}" unless record.dig('_annotation', 'cve_id') == id
          cve = record.fetch('cve')
          next unless cve.key?('configurations')
          configs = cve.fetch('configurations').map { |config| config.merge('source' => 'anchore') }
          overrides[id] = JSON.generate(configs)
        end
      end
    end
    raise IOError, 'No CVE records in Anchore archive' unless found_records
    overrides
  end
end
