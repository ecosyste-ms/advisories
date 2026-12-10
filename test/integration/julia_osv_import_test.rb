require 'test_helper'
require_relative '../support/zip_fixture'

class JuliaOsvImportTest < ActionDispatch::IntegrationTest
  include ZipFixture

  test 'imports Julia package ranges and looks them up by version' do
    source = Source.create!(name: 'OSV', kind: 'osv', url: 'https://osv.dev')
    create(:package, ecosystem: 'julia', name: 'Gettext_jll', last_synced_at: Time.current,
      version_numbers: %w[0.20.1+1 0.20.1+0])
    package = { ecosystem: 'Julia', name: 'Gettext_jll', purl: 'pkg:julia/Gettext_jll?uuid=78b55507-aeef-58d4-861c-77aaff3498b1' }
    affected = { package: package, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.20.1+1' }] }] }
    record = { id: 'JLSEC-2025-174', modified: '2026-07-23T22:30:16.230322517Z', affected: [affected] }
    base = Sources::Osv::BASE_URL
    stub_request(:get, %r{#{Regexp.escape(base)}/.+/modified_id\.csv}).to_return(body: '')
    stub_request(:get, "#{base}/Julia/modified_id.csv").to_return(body: "#{record[:modified]},#{record[:id]}\n")
    stub_request(:get, "#{base}/Julia/all.zip").to_return(body: zip("#{record[:id]}.json" => record.to_json))

    Sidekiq::Testing.fake! { assert_equal 1, source.sync_advisories }
    advisory = source.advisories.find_by!(uuid: record[:id])
    assert_equal [['0.20.1+0'], ['0.20.1+1']], advisory.packages.sole.values_at('affected_versions', 'unaffected_versions')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/Gettext_jll@0.20.1%2B0?uuid=78b55507-aeef-58d4-861c-77aaff3498b1' }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/Gettext_jll@0.20.1%2B1?uuid=78b55507-aeef-58d4-861c-77aaff3498b1' }
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/gettext_jll@0.20.1%2B1?uuid=78b55507-aeef-58d4-861c-77aaff3498b1' }
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/Gettext_jll@0.20.1%2B10?uuid=78b55507-aeef-58d4-861c-77aaff3498b1' }
    assert_response :success
    assert_empty response.parsed_body

    get lookup_api_v1_advisories_path, params: { purl: package[:purl] }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/gettext_jll?uuid=78b55507-aeef-58d4-861c-77aaff3498b1' }
    assert_response :success
    assert_equal [record[:id]], response.parsed_body.pluck('uuid')
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/Gettext_jll?uuid=00000000-0000-0000-0000-000000000000' }
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'none', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_path, params: { purl: 'pkg:julia/Gettext_jll@0.20.1%2B0?uuid=00000000-0000-0000-0000-000000000000' }
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'none', response.headers['X-Lookup-Coverage']
  end
end
