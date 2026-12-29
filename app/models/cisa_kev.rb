class CisaKev < ApplicationRecord
  URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'.freeze

  def self.sync(http: PatchIndex::Http.new)
    rows = catalogue(http)
    transaction(requires_new: true) do
      connection_pool.with_connection { |db| db.execute('LOCK TABLE cisa_kevs IN SHARE ROW EXCLUSIVE MODE') }
      next 0 if (current = maximum(:released_at)) && current >= rows.first[:released_at].floor(6)

      delete_all
      insert_all!(rows, returning: false)
      rows.size
    end
  end

  def self.catalogue(http)
    feed = http.json(URL)
    entries = feed.fetch('vulnerabilities')
    raise IOError, 'Incomplete KEV catalogue' unless entries.any? && entries.size == feed.fetch('count')

    released_at = Time.iso8601(feed.fetch('dateReleased'))
    entries.map do |entry|
      cve = entry.fetch('cveID').upcase
      raise IOError, 'Invalid KEV identifier' unless /\ACVE-\d{4}-\d{4,}\z/.match?(cve)

      { cve: cve, released_at: released_at, date_added: Date.iso8601(entry.fetch('dateAdded')),
        vendor: entry.fetch('vendorProject'), product: entry.fetch('product'),
        required_action: entry.fetch('requiredAction'), due_date: Date.iso8601(entry.fetch('dueDate')),
        known_ransomware_campaign_use: entry.fetch('knownRansomwareCampaignUse') }
    end
  end
end
