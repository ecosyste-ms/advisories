require 'test_helper'
require_relative '../support/zip_fixture'

class CranOsvImportTest < ActionDispatch::IntegrationTest
  include ZipFixture

  test 'imports CRAN package ranges and looks them up by version' do
    source = Source.create!(name: 'OSV', kind: 'osv', url: 'https://osv.dev')
    create(:package, ecosystem: 'cran', name: 'png', last_synced_at: Time.current,
      version_numbers: %w[0.1-9 0.1-8])
    package = { ecosystem: 'CRAN', name: 'png', purl: 'pkg:cran/png' }
    affected = { package: package, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0.1-3' }, { fixed: '0.1-9' }] }] }
    record = { id: 'RSEC-2026-1', modified: '2026-03-26T23:00:06.560158Z', affected: [affected] }
    base = Sources::Osv::BASE_URL
    stub_request(:get, %r{#{Regexp.escape(base)}/.+/modified_id\.csv}).to_return(body: '')
    stub_request(:get, "#{base}/CRAN/modified_id.csv").to_return(body: "#{record[:modified]},#{record[:id]}\n")
    stub_request(:get, "#{base}/CRAN/all.zip").to_return(body: zip("#{record[:id]}.json" => record.to_json))

    Sidekiq::Testing.fake! { assert_equal 1, source.sync_advisories }
    advisory = source.advisories.find_by!(uuid: record[:id])
    assert_equal [['0.1-8'], ['0.1-9']], advisory.packages.sole.values_at('affected_versions', 'unaffected_versions')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:cran/png@0.1-8' }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:cran/png@0.1-9' }
    assert_response :success
    assert_empty response.parsed_body

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:cran/png@0.1.8' }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:cran/png@0.1-10' }
    assert_response :success
    assert_empty response.parsed_body
  end
end
