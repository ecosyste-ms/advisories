module NvdFeedStub
  def stub_feed(entries, year: 2024, total: entries.size)
    json = { totalResults: total, vulnerabilities: entries }.to_json
    url = "#{NvdRepositoryLink::YearlyFeed::BASE}-#{year}"
    stub_request(:get, "#{url}.meta").to_return(body: "size:#{json.bytesize}\nsha256:#{Digest::SHA256.hexdigest(json)}")
    stub_request(:get, "#{url}.json.gz").to_return(body: ActiveSupport::Gzip.compress(json))
  end
end
