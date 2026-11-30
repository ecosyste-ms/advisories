require 'test_helper'
require_relative '../../../support/zip_fixture'

class Api::V1::CpeLookupTest < ActionDispatch::IntegrationTest
  include ZipFixture

  PRODUCT = 'cpe:2.3:a:argoproj:argo_workflows'
  MODULE_NAME = 'github.com/argoproj/argo-workflows'
  REPO = "https://#{MODULE_NAME}"

  def snapshot(rows)
    Tempfile.create('fixture.db') do |file|
      SQLite3::Database.open(file.path) do |db|
        db.execute('CREATE TABLE purl2cpe(purl TEXT, cpe TEXT)')
        rows.each { |purl, cpe| db.execute('INSERT INTO purl2cpe VALUES (?, ?)', [purl, cpe]) }
      end
      zip('purl2cpe.db' => File.binread(file.path))
    end
  end

  def lookup(cpe)
    get lookup_api_v1_advisories_url, params: { cpe: cpe }, as: :json
  end

  test 'imported product mappings work for published and unseen versions' do
    url = CpeMapping::Importer::ARCHIVE_URL
    purls = ["pkg:golang/#{MODULE_NAME}", 'pkg:github/argoproj/argo-workflows']
    rows = purls.product(%w[4.0.5 4.0.6].map { |v| "#{PRODUCT}:#{v}:*:*:*:*:go:*:*" })
    rows << ['pkg:npm/missing-cpe', nil]
    stub_request(:get, url).to_return(body: snapshot(rows))
    assert_equal 1, CpeMapping::Importer.sync
    assert_equal purls.sort, CpeMapping.find(PRODUCT).purls

    advisory = create(:advisory, packages: [{ ecosystem: 'go', package_name: "#{MODULE_NAME}/v4",
      versions: [{ vulnerable_version_range: '>= 4.0.0, < 4.0.6' }] }])
    repo_only = create(:advisory, packages: [], references: [REPO])
    %w[4.0.4 4.0.5].each do |v|
      lookup("#{PRODUCT}:#{v}:*:*:*:*:go:*:*")
      assert_response :success
      assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
    end
    lookup("#{PRODUCT}:4.0.6:*:*:*:*:go:*:*")
    assert_response :success
    assert_empty response.parsed_body
    lookup("#{PRODUCT}:*:*:*:*:*:*:*:*")
    assert_equal [advisory.uuid, repo_only.uuid].sort, response.parsed_body.pluck('uuid').sort
    lookup('cpe:2.3:*:argoproj:argo_workflows:4.0.5:*:*:*:*:go:*:*')
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
    assert_requested :get, url, times: 1

    stub_request(:get, url).to_return(body: snapshot([]))
    assert_raises(IOError) { CpeMapping::Importer.sync }
    assert_equal purls.sort, CpeMapping.find(PRODUCT).purls
    lock_held = CpeMapping.connection.select_value(<<~SQL)
      SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()
        AND objid = hashtext('cpe_mappings:sync')::oid AND granted)
    SQL
    assert_not lock_held

    stub_request(:get, url).to_return(body: snapshot([['pkg:npm/other', 'cpe:2.3:a:test:other:1:*:*:*:*:*:*:*']]))
    CpeMapping::Importer.sync
    assert_nil CpeMapping.find_by(product_cpe: PRODUCT)
  end

  test 'a repository mapping matches the canonical casing stored on the advisory' do
    product = 'cpe:2.3:a:openapi-generator:openapi_generator'
    cpe = "#{product}:*:*:*:*:*:*:*:*"
    rows = [['pkg:github/openapitools/openapi-generator', cpe]]
    stub_request(:get, CpeMapping::Importer::ARCHIVE_URL).to_return(body: snapshot(rows))
    CpeMapping::Importer.sync
    repository = 'https://github.com/OpenAPITools/openapi-generator'
    advisory = create(:advisory, references: [repository], packages: [])

    lookup(cpe)
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')

    get lookup_api_v1_advisories_url, params: { repository_url: repository.downcase }, as: :json
    assert_response :success
    assert_empty response.parsed_body
  end

  test 'imported npm scopes match advisories for the scoped package' do
    product = 'cpe:2.3:a:apollographql:apollo_server'
    cpe = "#{product}:*:*:*:*:*:node.js:*:*"
    rows = ['pkg:npm/@apollo/server', 'pkg:npm/%40apollo/server'].map { |purl| [purl, cpe] }
    stub_request(:get, CpeMapping::Importer::ARCHIVE_URL).to_return(body: snapshot(rows))
    CpeMapping::Importer.sync
    assert_equal ['pkg:npm/%40apollo/server'], CpeMapping.find(product).purls

    advisory = create(:advisory, packages: [{ ecosystem: 'npm', package_name: '@apollo/server' }])
    lookup(cpe)
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
  end

  test 'invalid or unsupported CPE constraints do not broaden the lookup' do
    ['junk', {}, "#{PRODUCT}:*:foo:*:*:*:go:*:*", "#{PRODUCT}:4.0.*:*:*:*:*:go:*:*"].each do |cpe|
      lookup(cpe)
      assert_response :bad_request
    end
    lookup('cpe:2.3:a:unlisted:product:1:*:*:*:*:*:*:*')
    assert_response :success
    assert_empty response.parsed_body
  end

  test 'escaped separators in a product name are part of the mapping key' do
    key = 'cpe:2.3:a:vendor:literal\:colon'
    CpeMapping.create!(product_cpe: key, purls: ['pkg:npm/test-package'])
    advisory = create(:advisory)
    lookup("#{key}:0.5:*:*:*:*:node.js:*:*")
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
  end
end
