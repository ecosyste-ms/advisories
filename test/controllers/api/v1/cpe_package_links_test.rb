require 'test_helper'
require 'rake'

class Api::V1::CpePackageLinksTest < ActionDispatch::IntegrationTest
  PRODUCT = 'cpe:2.3:a:cloudflare:quiche'
  REPO = 'https://github.com/cloudflare/quiche'
  ID = 'CVE-2025-4820'
  METADATA = 'https://packages.ecosyste.ms/api/v1/registries/crates.io/packages/quiche'

  setup do
    load Rails.root.join('lib/tasks/cpe_mappings.rake') unless Rake::Task.task_defined?('cpe_mappings:link_packages')
    @source = create(:source, kind: 'osv', metadata: { 'osv_synced' => { 'GIT' => '2025-01-01T00:00:00Z' } })
    create(:registry, ecosystem: 'cargo', name: 'crates.io')
    CpeMapping.upsert({ product_cpe: PRODUCT, purls: ['pkg:github/cloudflare/quiche', 'pkg:cargo/quiche'] }, unique_by: :product_cpe)
    base = Sources::Osv::BASE_URL
    %w[Debian Ubuntu opam].each { |export| stub_request(:get, "#{base}/#{export}/modified_id.csv").to_return(body: '') }
    @modified = '2025-06-18T16:15:28Z'
    stub_request(:get, "#{base}/GIT/modified_id.csv").to_return(body: "#{@modified},#{ID}\n")
    @range = { type: 'GIT', repo: REPO, database_specific: { extracted_events: [{ cpe: "#{PRODUCT}:*:*:*:*:*:rust:*:*" }] } }
    @metadata = stub_request(:get, METADATA).to_return(body: {name: 'quiche', ecosystem: 'cargo', repository_url: REPO}.to_json,
      headers: {'Content-Type' => 'application/json'})
  end

  def import(ranges)
    record = {id: ID, modified: @modified, aliases: ['GHSA-2v9p-3p3h-w56j'], affected: [{ranges: ranges}]}
    stub_request(:get, "#{Sources::Osv::BASE_URL}/GIT/#{ID}.json").to_return(body: record.to_json)
    @source.sync_advisories
    Advisory.find_by!(uuid: ID)
  end

  def refresh
    Rake::Task['cpe_mappings:link_packages'].execute
    get related_packages_api_v1_advisory_url(ID), as: :json
    assert_response :success
    response.parsed_body
  end

  test 'OSV range, SCANOSS product and published repository link an unlisted crate' do
    advisory = import([@range])
    assert_equal({ PRODUCT => [REPO] }, advisory.osv_cpe_repositories)
    assert_equal ['quiche', 'cpe', 'pkg:cargo/quiche'], refresh.sole.values_at('name', 'match_kind', 'purl')
    assert_empty advisory.reload.packages
    assert_requested @metadata, times: 1
    get ecosystem_package_path('cargo', 'quiche')
    assert_response :success
    assert_select "a[href=?]", advisory_path(advisory)
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:cargo/quiche' }, as: :json
    assert_equal [ID], response.parsed_body.pluck('uuid')
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:cargo/quiche@0.1.0' }, as: :json
    assert_empty response.parsed_body

    advisory.sync_related_packages
    @metadata.to_return(status: 503)
    assert_equal ['quiche'], refresh.pluck('name')
    duplicate = create(:advisory, identifiers: ['GHSA-2v9p-3p3h-w56j'], packages: [{ecosystem: 'cargo', package_name: 'quiche'}])
    assert_empty refresh
    duplicate.update!(withdrawn_at: Time.current)
    assert_empty refresh
  end

  test 'a repository from another range cannot corroborate the CPE' do
    import([@range.merge(repo: 'https://github.com/stnoonan/spnego-http-auth-nginx-module'), {type: 'GIT', repo: REPO}])
    assert_empty refresh
    assert_not_requested @metadata
  end

  test 'publication changes and mapping removals prune only inferred links' do
    advisory = import([@range])
    create(:related_package, advisory: advisory, match_kind: 'repackage')
    assert_includes refresh.pluck('match_kind'), 'cpe'
    @metadata.to_return(body: {name: 'quiche', ecosystem: 'cargo', repository_url: 'https://github.com/other/project'}.to_json,
      headers: {'Content-Type' => 'application/json'})
    assert_equal ['repackage'], refresh.pluck('match_kind')
    CpeMapping.find(PRODUCT).update!(purls: ['pkg:cargo/quiche'])
    assert_equal ['repackage'], refresh.pluck('match_kind')
  end

  test 'an unchanged OSV revision imported before the migration gets its CPE evidence' do
    advisory = import([@range])
    advisory.update_column(:osv_cpe_repositories, nil)
    @source.sync_advisories
    assert_equal({ PRODUCT => [REPO] }, advisory.reload.osv_cpe_repositories)
    assert_equal ['quiche'], refresh.pluck('name')
  end

  test 'a package matched by both sources keeps its repository link after losing the CPE match' do
    advisory = import([@range])
    pkg = create(:package, ecosystem: 'cargo', name: 'quiche')
    link = create(:related_package, advisory: advisory, package: pkg, match_kind: 'unknown', name_match: false, repo_package_count: 3)
    assert_equal ['cpe'], refresh.pluck('match_kind')
    CpeMapping.find(PRODUCT).update!(purls: [])
    assert_equal ['unknown'], refresh.pluck('match_kind')
    assert_equal 3, link.reload.repo_package_count
  end
end
