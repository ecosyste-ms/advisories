require_relative 'zip_fixture'

module NvdFeedStub
  include ZipFixture

  def stub_anchore(records = { 'CVE-2024-1000' => {} })
    files = records.to_h do |id, cve|
      path = "nvd-data-overrides-main/data/#{id.split('-')[1]}/#{id}.json"
      [path, { _annotation: { cve_id: id }, cve: cve }.to_json]
    end
    stub_request(:get, NvdRepositoryLink::AnchoreOverrides::URL).to_return(body: zip(files))
  end

  def stub_feed(entries, year: 2024, total: entries.size)
    stub_anchore
    json = { totalResults: total, vulnerabilities: entries }.to_json
    url = "#{NvdRepositoryLink::YearlyFeed::BASE}-#{year}"
    stub_request(:get, "#{url}.meta").to_return(body: "size:#{json.bytesize}\nsha256:#{Digest::SHA256.hexdigest(json)}")
    stub_request(:get, "#{url}.json.gz").to_return(body: ActiveSupport::Gzip.compress(json))
  end
end
