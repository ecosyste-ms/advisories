require 'test_helper'
require_relative '../support/zip_fixture'

class AlpineOsvImportTest < ActionDispatch::IntegrationTest
  include ZipFixture

  test 'imports Alpine package ranges and looks them up by version' do
    source = Source.create!(name: 'OSV', kind: 'osv', url: 'https://osv.dev')
    create(:package, ecosystem: 'alpine', name: 'rsyslog', last_synced_at: Time.current,
      version_numbers: %w[8.2512.0-r2 8.2512.0-r1])
    package = { ecosystem: 'Alpine:v3.23', name: 'rsyslog', purl: 'pkg:apk/alpine/rsyslog?arch=source' }
    affected = { package: package, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '8.2512.0-r2' }] }] }
    record = { id: 'ALPINE-CVE-2026-129833', modified: '2026-11-26T10:30:02.778211393Z', affected: [affected] }
    record[:affected] << { package: package.merge(ecosystem: 'Alpine:v3.22'),
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '9.0-r0' }] }] }
    create(:registry, name: 'alpine-edge', ecosystem: 'alpine', default: true)
    registry = create(:registry, name: 'alpine-v3.23', ecosystem: 'alpine')
    assert_equal registry, Registry.find_by_ecosystem('alpine')
    base = Sources::Osv::BASE_URL
    stub_request(:get, %r{#{Regexp.escape(base)}/.+/modified_id\.csv}).to_return(body: '')
    stub_request(:get, "#{base}/Alpine/modified_id.csv").to_return(body: "#{record[:modified]},#{record[:id]}\n")
    stub_request(:get, "#{base}/Alpine/all.zip").to_return(body: zip("#{record[:id]}.json" => record.to_json))

    Sidekiq::Testing.fake! { assert_equal 1, source.sync_advisories }
    advisory = source.advisories.find_by!(uuid: record[:id])
    assert_equal [['8.2512.0-r1'], ['8.2512.0-r2']], advisory.packages.sole.values_at('affected_versions', 'unaffected_versions')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:apk/alpine/rsyslog@8.2512.0-r1?distro=alpine-3.23.4' }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:apk/alpine/rsyslog@8.2512.0-r2?distro=alpine-3.23.4' }
    assert_response :success
    assert_empty response.parsed_body

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:apk/alpine/rsyslog@8.2512.0-r10?distro=alpine-3.23.4' }
    assert_response :success
    assert_empty response.parsed_body

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:apk/alpine/rsyslog@8.2512.0-r1?distro=alpine-3.22' }
    assert_response :bad_request
  end
end
