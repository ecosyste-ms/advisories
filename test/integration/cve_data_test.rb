require 'test_helper'

class CveDataTest < ActionDispatch::IntegrationTest
  setup do
    @cve = 'CVE-2020-0601'
    @other = 'CVE-2023-20914'
    @advisory = create(:advisory, uuid: @cve, identifiers: [@cve], epss_percentage: 0.1, epss_percentile: 0.2)
    @score = EpssScore.create!(cve: @cve, probability: 0.89078, percentile: 0.99785, score_date: '2026-12-29')
    CisaKev.create!(cve: @cve, released_at: Time.current, date_added: '2021-11-03', vendor: 'Microsoft',
      product: 'Windows', required_action: 'Apply updates.', due_date: '2022-05-03', known_ransomware_campaign_use: 'Unknown')
  end

  test 'a new score changes conditional responses without editing the advisory' do
    url = api_v1_advisory_url(@advisory)
    get url, as: :json
    assert_response :success
    original = response.parsed_body
    assert_equal [0.89078, 0.99785], original.values_at('epss_percentage', 'epss_percentile')
    assert_equal 'Unknown', original.dig('cve_data', @cve, 'kev', 'known_ransomware_campaign_use')
    etag = response.headers.fetch('ETag')
    @score.update!(probability: 0.9, score_date: '2026-12-30')
    get url, headers: { 'If-None-Match' => etag }, as: :json
    assert_response :success
    assert_equal original['updated_at'], response.parsed_body['updated_at']
    assert_equal 0.9, response.parsed_body['epss_percentage']
    assert_equal '2026-12-30', response.parsed_body.dig('cve_data', @cve, 'epss', 'score_date')
  end

  test 'sources share CVE data and multi-CVE advisories retain their source scores' do
    multi = create(:advisory, uuid: 'GHSA-example', identifiers: [@other, @cve.downcase],
      epss_percentage: 0.15, epss_percentile: 0.4)
    EpssScore.create!(cve: @other, probability: 0.0006, percentile: 0.00009, score_date: '2026-12-29')
    get api_v1_advisories_url, as: :json
    assert_response :success
    rows = response.parsed_body.index_by { |row| row['uuid'] }
    detail = rows.fetch(multi.uuid)
    assert_equal [0.15, 0.4], detail.values_at('epss_percentage', 'epss_percentile')
    assert_equal rows.fetch(@cve).dig('cve_data', @cve), detail.dig('cve_data', @cve)
    assert_equal 0.0006, detail.dig('cve_data', @other, 'epss', 'probability')
    assert_not detail.dig('cve_data', @other).key?('kev')

    post osv_query_url, params: { purl: 'pkg:npm/test-package' }, as: :json
    assert_response :success
    result = response.parsed_body.fetch('vulns').find { |row| row['id'] == multi.uuid }
    assert_equal detail['cve_data'], result.dig('database_specific', 'cve_data')
  end

  test 'the website groups KEV and daily scores by CVE and refreshes the page when a score changes' do
    @advisory.update!(identifiers: [@cve, @other], epss_percentage: nil, epss_percentile: nil)
    EpssScore.create!(cve: @other, probability: 0.0006, percentile: 0.00009, score_date: '2026-12-29')
    get advisory_url(@advisory)
    assert_response :success
    assert_select '.badge', text: /CISA KEV/
    assert_select '.sidebar section', count: 2
    assert_select '.sidebar section', text: /CVE-2020-0601.*89.08%.*Microsoft Windows.*Unknown.*2022-05-03/m
    assert_select '.sidebar section', text: /CVE-2023-20914.*0.06%.*0.009%/m
    assert_select '.sidebar section', text: /CISA KEV/, count: 1
    etag = response.headers.fetch('ETag')
    @score.update!(probability: 0.25)
    get advisory_url(@advisory), headers: { 'If-None-Match' => etag }
    assert_response :success
    assert_select '.sidebar strong', text: 'EPSS 25%'
  end

  test 'website EPSS sorting and the header use daily probabilities before source scores' do
    create(:advisory, uuid: 'other', title: 'Second', epss_percentage: 0.6)
    create(:advisory, uuid: 'unknown', title: 'Third')
    get advisories_url, params: { sort: 'epss_percentage', order: 'desc' }
    assert_response :success
    assert_equal [@advisory.uuid, 'other', 'unknown'], css_select('.listing__meta').map { |el| el.text.strip }
    get advisory_url(@advisory)
    assert_select '.advisory-header__meta__text', text: /EPSS 89.08%/, count: 1
    @score.destroy!
    get advisory_url(@advisory)
    assert_select '.advisory-header__meta__text', text: /EPSS 10%/, count: 1
  end

  test 'EPSS ordering uses the scores returned by the index' do
    other = create(:advisory, uuid: 'other', identifiers: [@other], epss_percentage: 0.6)
    get api_v1_advisories_url, params: { sort: 'epss_percentage,published_at', order: 'desc,asc' }, as: :json
    assert_response :success
    assert_equal [@advisory.uuid, other.uuid], response.parsed_body.pluck('uuid')
  end

  test 'lookup handles KEV without a score and retains the source fallback' do
    @score.destroy!
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:npm/test-package' }, as: :json
    assert_response :success
    row = response.parsed_body.sole
    assert_equal 0.1, row['epss_percentage']
    assert_equal 'Microsoft', row.dig('cve_data', @cve, 'kev', 'vendor')
    assert_not row.dig('cve_data', @cve).key?('epss')
  end
end
