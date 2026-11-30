class NvdRepositoryLink < ApplicationRecord
  belongs_to :advisory

  API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
  PRODUCT = 'cpe:2.3:a:postgresql:postgresql'

  def self.sync(http: PatchIndex::Http.new(interval: 6))
    connection_pool.with_connection do |db|
      lock = "hashtext('nvd:sync_repository_links')"
      unless db.uncached { db.select_value("SELECT pg_try_advisory_lock(#{lock})") }
        raise IOError, 'Another NVD repository sync is running'
      end
      begin
        raise IOError, 'Import the SCANOSS mappings before syncing NVD repository links' unless CpeMapping.exists?
        mapping = JSON.parse(CpeMapping::Repology.path.read)[PRODUCT]
        repository = mapping&.fetch('repository_url')
        records = repository ? configurations_for_product(PRODUCT, http) : {}
        replace_product_links(PRODUCT, repository, records)
      ensure
        db.uncached { db.select_value("SELECT pg_advisory_unlock(#{lock})") }
      end
    end
  end

  def self.configurations_for_product(product, http)
    records = {}
    seen = Set.new
    total = nil
    loop do
      query = URI.encode_www_form(virtualMatchString: product, resultsPerPage: 250, startIndex: seen.size)
      page = http.json("#{API_URL}?#{query}")
      total ||= page.fetch('totalResults')
      entries = page.fetch('vulnerabilities')
      unless total.is_a?(Integer) && total >= 0 && page['totalResults'] == total && page['startIndex'] == seen.size && entries.is_a?(Array)
        raise IOError, 'Inconsistent NVD result page'
      end
      entries.each do |entry|
        cve = entry.fetch('cve')
        id = cve.fetch('id')
        raise IOError, 'Invalid or duplicate NVD CVE' unless /\ACVE-\d{4}-\d{4,}\z/.match?(id) && seen.add?(id)
        next if cve['vulnStatus'] == 'Rejected'
        configurations = cve.fetch('configurations', []).select { |config| vulnerable_product?(config, product) }
        records[id] = configurations if configurations.any?
      end
      return records if seen.size == total
      raise IOError, 'Incomplete NVD result set' if entries.empty? || seen.size > total
    end
  end

  def self.vulnerable_product?(config, product)
    return false if config['negate']
    config.fetch('nodes').any? do |node|
      next false if node['negate']
      node.fetch('cpeMatch').any? do |match|
        match.fetch('vulnerable') == true && match.fetch('criteria').downcase.start_with?("#{product}:")
      end
    end
  end

  def self.replace_product_links(product, repository, records)
    transaction do
      mapping = CpeMapping.find_by(product_cpe: product)
      confirmed = mapping && repository && CpeMapping::Repology.repository_urls(mapping.purls).include?(repository)
      rows = confirmed ? rows_for(product, repository, records) : []
      where(product_cpe: product).delete_all
      rows.each_slice(500) { |batch| insert_all!(batch) }
      rows.size
    end
  end

  def self.rows_for(product, repository, records)
    return [] if records.empty?
    ids = records.keys
    matches = Advisory.not_withdrawn
    matches.where(uuid: ids).or(matches.where('identifiers && ARRAY[?]::varchar[]', ids))
      .pluck(:id, :uuid, :identifiers).flat_map do |id, uuid, identifiers|
        [uuid, *identifiers].uniq.filter_map do |cve|
          next unless records.key?(cve)
          { advisory_id: id, cve: cve, product_cpe: product, repository_url: repository, configurations: records.fetch(cve) }
        end
      end
  end
end
