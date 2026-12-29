require 'test_helper'

class CveFeedsTest < ActiveSupport::TestCase
  setup do
    @http = PatchIndex::Http.new(interval: 0)
    @entry = { cveID: 'CVE-2020-0601', vendorProject: 'Microsoft', product: 'Windows',
      dateAdded: '2021-11-03', dueDate: '2022-05-03', requiredAction: 'Apply updates.',
      knownRansomwareCampaignUse: 'Unknown' }
  end

  def publish_kev(entries, count: entries.size, released: '2026-12-29T17:48:43.0698Z')
    stub_request(:get, CisaKev::URL).to_return(body: { count: count, dateReleased: released, vulnerabilities: entries }.to_json)
  end

  def publish_epss(rows, date: '2026-12-29')
    data = "#model_version:v2026.06.15,score_date:#{date}T12:00:20Z\ncve,epss,percentile\n#{rows}"
    stub_request(:get, EpssScore::URL).to_return(body: Zlib.gzip(data))
  end

  test 'KEV keeps unknown ransomware status distinct from a known campaign' do
    publish_kev([@entry, @entry.merge(cveID: 'CVE-2026-142748', knownRansomwareCampaignUse: 'Known')])
    assert_equal 2, CisaKev.sync(http: @http)
    assert_equal %w[Unknown Known], CisaKev.order(:cve).pluck(:known_ransomware_campaign_use)
    assert_equal Date.new(2022, 5, 3), CisaKev.find(@entry[:cveID]).due_date
    assert_equal 0, CisaKev.sync(http: @http)
    publish_kev([@entry], released: '2026-12-30T12:00:00Z')
    assert_equal 1, CisaKev.sync(http: @http)
    assert_equal [@entry[:cveID]], CisaKev.pluck(:cve)
  end

  test 'KEV rejects incomplete catalogues' do
    publish_kev([@entry], count: 2)
    assert_raises(IOError) { CisaKev.sync(http: @http) }
  end

  test 'FIRST scores retain fractional units and scientific notation' do
    publish_epss("CVE-2020-0601,0.89078,0.99785\nCVE-2023-20914,0.0006,9e-05\n")
    assert_equal 2, EpssScore.sync(http: @http)
    assert_equal [0.89078, 0.99785, Date.new(2026, 12, 29)], EpssScore.find('CVE-2020-0601').values_at(:probability, :percentile, :score_date)
    assert_in_delta 0.00009, EpssScore.find('CVE-2023-20914').percentile, 0.000001
    assert_equal 0, EpssScore.sync(http: @http)
  end

  test 'invalid, incomplete or older scores cannot replace a complete feed' do
    publish_epss("CVE-2020-0601,0.5,0.6\nCVE-2023-20914,0.3,0.4\n")
    EpssScore.sync(http: @http)
    publish_epss("CVE-2020-0601,0.2,0.3\nCVE-2023-20914,4,0.6\n", date: '2026-12-30')
    assert_raises(IOError) { EpssScore.sync(http: @http) }
    publish_epss("CVE-2020-0601,0.2,0.3\n", date: '2026-12-30')
    assert_raises(IOError) { EpssScore.sync(http: @http) }
    publish_epss("CVE-2020-0601,0.2,0.3\n", date: '2026-12-28')
    assert_equal 0, EpssScore.sync(http: @http)
    assert_equal 2, EpssScore.count
    assert_equal 0.5, EpssScore.find('CVE-2020-0601').probability
  end
end
