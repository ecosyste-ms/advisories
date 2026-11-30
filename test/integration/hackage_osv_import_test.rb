require 'test_helper'
require_relative '../support/zip_fixture'

class HackageOsvImportTest < ActionDispatch::IntegrationTest
  include ZipFixture

  test 'imports Hackage package ranges and looks them up by version' do
    source = Source.create!(name: 'OSV', kind: 'osv', url: 'https://osv.dev')
    create(:package, ecosystem: 'hackage', name: 'unordered-containers', last_synced_at: Time.current,
      version_numbers: %w[0.2.21.1 0.2.21])
    package = { ecosystem: 'Hackage', name: 'unordered-containers', purl: 'pkg:hackage/unordered-containers' }
    affected = { package: package, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0.2.0.1' }, { fixed: '0.2.21.1' }] }] }
    record = { id: 'HSEC-2026-0018', modified: '2026-11-30T12:15:02.503733942Z', affected: [affected] }
    base = Sources::Osv::BASE_URL
    stub_request(:get, %r{#{Regexp.escape(base)}/.+/modified_id\.csv}).to_return(body: '')
    stub_request(:get, "#{base}/Hackage/modified_id.csv").to_return(body: "#{record[:modified]},#{record[:id]}\n")
    stub_request(:get, "#{base}/Hackage/all.zip").to_return(body: zip("#{record[:id]}.json" => record.to_json))

    Sidekiq::Testing.fake! { assert_equal 1, source.sync_advisories }
    advisory = source.advisories.find_by!(uuid: record[:id])
    assert_equal [['0.2.21'], ['0.2.21.1']], advisory.packages.sole.values_at('affected_versions', 'unaffected_versions')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:hackage/unordered-containers@0.2.21' }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:hackage/unordered-containers@0.2.21.1' }
    assert_response :success
    assert_empty response.parsed_body

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:hackage/unordered-containers@0.2.0' }
    assert_response :success
    assert_empty response.parsed_body
  end
end
