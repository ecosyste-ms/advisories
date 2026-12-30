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
    Sources::Osv::EXPORTS.each_key { |export| stub_request(:get, "#{base}/#{export}/modified_id.csv").to_return(body: '') }
    @modified = '2025-06-18T16:15:28Z'
    stub_request(:get, "#{base}/GIT/modified_id.csv").to_return(body: "#{@modified},#{ID}\n")
    @range = { type: 'GIT', repo: REPO, database_specific: { extracted_events: [{ cpe: "#{PRODUCT}:*:*:*:*:*:rust:*:*" }] } }
    @metadata = stub_request(:get, METADATA).to_return(body: {name: 'quiche', ecosystem: 'cargo', repository_url: REPO,
      latest_release_number: '0.24.3', registry_url: 'https://crates.io/crates/quiche'}.to_json,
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
    assert_equal '0.24.3', Package.find_by_identity('cargo', 'quiche').latest_release_number
    assert_equal 'https://crates.io/crates/quiche', refresh.sole['registry_url']
    assert_requested @metadata, times: 2
    get ecosystem_package_path('cargo', 'quiche')
    assert_response :success
    assert_select "a[href=?]", advisory_path(advisory), count: 0
    get css_select('a.nav-link[href*="tab=potential"]').sole["href"]
    assert_response :success
    assert_select "a[href=?]", advisory_path(advisory)
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:cargo/quiche' }, as: :json
    assert_equal [ID], response.parsed_body.pluck('uuid')
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:cargo/quiche@0.1.0' }, as: :json
    assert_empty response.parsed_body

    advisory.sync_related_packages
    travel 2.days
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
    travel 2.days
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

  test 'an older OSV revision is not downloaded to backfill a newer local record' do
    advisory = import([@range])
    advisory.update_columns(osv_cpe_repositories: nil, updated_at: Time.iso8601(@modified) + 1.second)
    2.times { @source.sync_advisories }
    assert_requested :get, "#{Sources::Osv::BASE_URL}/GIT/#{ID}.json", times: 1
    assert_nil advisory.reload.osv_cpe_repositories
  end

  test 'a range-level CPE matches the same GitLab subgroup in OSV and registry URLs' do
    CpeMapping.find(PRODUCT).update!(purls: ['pkg:gitlab/group/libs/quiche', 'pkg:cargo/quiche'])
    stub_request(:get, METADATA).to_return(body: {name: 'quiche', ecosystem: 'cargo', repository_url: 'https://gitlab.com/GROUP/Libs/Quiche/'}.to_json,
      headers: {'Content-Type' => 'application/json'})
    import([@range.merge(repo: 'https://gitlab.com/Group/Libs/Quiche.git', database_specific: {cpe: "#{PRODUCT}:*:*:*:*:*:*:*:*"})])
    assert_equal ['quiche'], refresh.pluck('name')
    assert_equal ['quiche'], refresh.pluck('name')
  end

  test 'the lookup excludes a withdrawn CPE link before the next refresh' do
    advisory = import([@range])
    assert_equal ['quiche'], refresh.pluck('name')
    advisory.update_column(:withdrawn_at, Time.current)
    get lookup_api_v1_advisories_url, params: {purl: 'pkg:cargo/quiche'}, as: :json
    assert_response :success
    assert_empty response.parsed_body
  end

  test 'an active CPE match wins over a withdrawn direct match for the same CVE' do
    advisory = import([@range])
    other = create(:advisory, identifiers: [ID], withdrawn_at: Time.current,
      packages: [{ecosystem: 'cargo', package_name: 'quiche'}])
    assert_equal ['quiche'], refresh.pluck('name')
    get lookup_api_v1_advisories_url, params: {purl: 'pkg:cargo/quiche'}, as: :json
    assert_response :success
    assert_equal [ID], response.parsed_body.pluck('uuid')

    advisory.update_column(:withdrawn_at, Time.current)
    get lookup_api_v1_advisories_url, params: {purl: 'pkg:cargo/quiche'}, as: :json
    assert_response :success
    assert_equal [other.uuid], response.parsed_body.pluck('uuid')
  end

  test 'a failed snapshot download still links packages with the previous mappings' do
    import([@range])
    stub_request(:get, CpeMapping::Importer::ARCHIVE_URL).to_return(status: 404)
    assert_raises(PatchIndex::Http::Error) { Rake::Task['cpe_mappings:sync'].execute }
    get related_packages_api_v1_advisory_url(ID), as: :json
    assert_response :success
    assert_equal ['quiche'], response.parsed_body.pluck('name')

    CpeMapping.delete_all
    assert_raises(PatchIndex::Http::Error) { Rake::Task['cpe_mappings:sync'].execute }
    assert_equal 1, RelatedPackage.where(match_kind: 'cpe').count
  end

  test 'a manual task reports when another session owns the CPE lock' do
    PG.connect(CpeMapping.connection.raw_connection.conninfo_hash.compact_blank) do |connection|
      connection.exec("SELECT pg_advisory_lock(hashtext('cpe_mappings:sync'))")
      %w[cpe_mappings:link_packages cpe_mappings:sync].each do |task|
        assert_output('', /another CPE sync holds the lock/) { Rake::Task[task].execute }
      end
    end
    assert_not_requested :get, CpeMapping::Importer::ARCHIVE_URL
  end

  test 'confirmed missing packages and registry identity mismatches remove stale links' do
    advisory = import([@range])
    pkg = create(:package, ecosystem: 'cargo', name: 'quiche')
    [404, 410, 200].each do |status|
      create(:related_package, advisory: advisory, package: pkg, match_kind: 'cpe', repo_package_count: nil)
      stub_request(:get, METADATA).to_return(status: status, body: {ecosystem: 'cargo', name: 'other', repository_url: REPO}.to_json,
        headers: {'Content-Type' => 'application/json'})
      assert_empty refresh
    end
  end

  test 'the advisory page revalidates when a CPE match is added or removed' do
    advisory = import([@range])
    get advisory_url(advisory)
    original = response.headers.fetch('ETag')
    refresh
    get advisory_url(advisory), headers: {'If-None-Match' => original}
    assert_response :success
    assert_select 'td', '0.24.3'
    linked = response.headers.fetch('ETag')
    get advisory_url(advisory), headers: {'If-None-Match' => linked}
    assert_response :not_modified
    CpeMapping.find(PRODUCT).update!(purls: [])
    refresh
    get advisory_url(advisory), headers: {'If-None-Match' => linked}
    assert_response :success
    assert_select 'td', {text: '0.24.3', count: 0}
  end

  test 'registry outages retry and confirmed missing packages expire from the shared cache' do
    import([@range])
    Rails.stubs(:cache).returns(ActiveSupport::Cache::MemoryStore.new)
    metadata = stub_request(:get, METADATA).to_return(status: 503).then.to_return(status: 404)
    assert_empty refresh
    assert_empty refresh
    travel 1.day
    assert_empty refresh
    assert_requested metadata, times: 2
    travel 2.days
    assert_empty refresh
    assert_requested metadata, times: 3
  end

  test 'a CPE match takes precedence over a fork match until the CPE mapping is removed' do
    advisory = import([@range])
    listing = [{ecosystem: 'cargo', name: 'quiche', repo_metadata: {fork: true}}]
    stub_request(:get, 'https://packages.ecosyste.ms/api/v1/packages/lookup').with(query: {repository_url: REPO, sort: 'created_at', order: 'asc', compact: 'true', page: '1'})
      .to_return(body: listing.to_json, headers: {'Content-Type' => 'application/json'})
    advisory.sync_related_packages
    link = advisory.related_packages.sole
    assert_equal 'repo_fork', link.match_kind
    assert_equal ['cpe'], refresh.pluck('match_kind')
    advisory.sync_related_packages
    assert_equal 'cpe', link.reload.match_kind
    CpeMapping.find(PRODUCT).update!(purls: [])
    assert_equal ['repo_fork'], refresh.pluck('match_kind')
    assert_equal 1, link.reload.repo_package_count
  end

  test 'losing both the repository listing and CPE mapping removes an overlapping link' do
    advisory = import([@range])
    pkg = create(:package, ecosystem: 'cargo', name: 'quiche')
    link = create(:related_package, advisory: advisory, package: pkg, match_kind: 'unknown', repo_package_count: 3)
    assert_equal ['cpe'], refresh.pluck('match_kind')
    advisory.sync_related_packages
    assert_nil link.reload.repo_package_count
    CpeMapping.find(PRODUCT).update!(purls: [])
    assert_empty refresh
  end
end
