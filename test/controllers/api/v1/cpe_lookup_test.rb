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

  test 'lookup coverage distinguishes a mapped product from an unknown product' do
    product = 'cpe:2.3:a:example:mapped'
    CpeMapping.create!(product_cpe: product, purls: ['pkg:npm/mapped'])

    lookup("#{product}:1.0:*:*:*:*:node.js:*:*")
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    lookup('cpe:2.3:a:example:unknown:1.0:*:*:*:*:node.js:*:*')
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'none', response.headers['X-Lookup-Coverage']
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

  test 'a GitLab subgroup mapping matches the full repository path from an OSV Git range' do
    product = 'cpe:2.3:a:wp-customerarea:wp_customer_area'
    path = 'wp-customerarea/plugins/customer-area'
    CpeMapping.create!(product_cpe: product, purls: ["pkg:gitlab/#{path}"])
    repo = "https://gitlab.com/#{path}"
    advisory = create(:advisory, references: [repo], affected_repository_urls: [repo], packages: [])
    sibling = 'https://gitlab.com/wp-customerarea/plugins/other'
    create(:advisory, references: [sibling], affected_repository_urls: [sibling], packages: [])

    lookup("#{product}:*:*:*:*:*:*:*:*")
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
  end

  test 'a tilde version skips incompatible mappings and respects the Debian target' do
    product = 'cpe:2.3:a:axios:axios'
    CpeMapping.create!(product_cpe: product, purls: ['pkg:npm/axios', 'pkg:deb/debian/node-axios'])
    advisory = create(:advisory, packages: [{ ecosystem: 'debian', package_name: 'node-axios',
      versions: [{ vulnerable_version_range: '< 1.7.0' }] }])
    version = '1.7.0\~rc1'

    lookup("#{product}:#{version}:*:*:*:*:*:*:*")
    assert_response :success
    assert_empty response.parsed_body

    lookup("#{product}:#{version}:*:*:*:*:debian:*:*")
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
  end

  test 'an incompatible version in one mapping preserves results from another' do
    product = 'cpe:2.3:a:example:test'
    CpeMapping.create!(product_cpe: product, purls: ['pkg:opam/test-package', 'pkg:npm/test-package'])
    advisory = create(:advisory)

    lookup("#{product}:v0.5:*:*:*:*:*:*:*")
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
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
