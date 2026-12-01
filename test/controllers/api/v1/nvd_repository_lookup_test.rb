require 'test_helper'
require 'rake'
require_relative '../../../support/nvd_feed_stub'

class Api::V1::NvdRepositoryLookupTest < ActionDispatch::IntegrationTest
  include NvdFeedStub
  PRODUCT = 'cpe:2.3:a:postgresql:postgresql'
  PURL = 'pkg:github/postgres/postgres'
  REPO = 'https://github.com/postgres/postgres'
  CVE = 'CVE-2024-10979'

  setup do
    load Rails.root.join('lib/tasks/nvd.rake') unless Rake::Task.task_defined?('nvd:sync_repository_links')
    PatchIndex::Http.any_instance.stubs(:sleep)
    @mapping = CpeMapping.create!(product_cpe: PRODUCT, purls: [PURL, 'pkg:gitlab/redhat/postgresql'])
    @advisory = create(:advisory, uuid: "DEBIAN-#{CVE}", identifiers: [CVE],
      packages: [{ecosystem: 'debian', package_name: 'postgresql-17'}])
    @match = {vulnerable: true, criteria: "#{PRODUCT}:*:*:*:*:*:*:*:*", versionStartIncluding: '12.0', versionEndExcluding: '12.21'}
    @config = {operator: 'AND', nodes: [
      {operator: 'OR', negate: false, cpeMatch: [@match]},
      {operator: 'OR', negate: false, cpeMatch: [{vulnerable: false, criteria: 'cpe:2.3:o:example:os:*:*:*:*:*:*:*:*'}]}
    ]}
  end

  def entry(id, configurations = [@config])
    {cve: {id: id, vulnStatus: 'Analyzed', configurations: configurations}}
  end

  def sync(count)
    assert_output("Synced #{count} NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
  end

  def lookup(repo = REPO)
    get lookup_api_v1_advisories_url, params: {repository_url: repo}, as: :json
    assert_response :success
    response.parsed_body
  end

  test 'a vulnerable NVD product links existing CVE aliases to the reviewed upstream repository' do
    absent = 'CVE-2024-1000'
    environmental = 'CVE-2024-1001'
    excluded = create(:advisory, uuid: environmental)
    configs = [{nodes: [{operator: 'OR', cpeMatch: [@match.merge(vulnerable: false)]}]},
      @config.merge(negate: true), {nodes: [{negate: true, cpeMatch: [@match]}]}]
    stub_feed([entry(CVE), entry(environmental, configs), entry(absent)])

    assert_empty lookup
    get api_v1_advisory_url(@advisory), as: :json
    old_etag = response.headers.fetch('ETag')
    assert_no_difference('Advisory.count') { 2.times { sync(1) } }
    assert_equal [REPO], lookup(REPO.upcase + '.git').sole['affected_repository_urls']
    assert_equal @advisory.uuid, lookup.sole['uuid']
    assert_equal [@config.deep_stringify_keys], @advisory.nvd_repository_links.sole.configurations
    assert_empty excluded.nvd_repository_links
    assert_nil @advisory.reload.affected_repository_urls
    assert_empty lookup('https://gitlab.com/redhat/postgresql')
    get api_v1_advisory_url(@advisory), headers: {'If-None-Match' => old_etag}, as: :json
    assert_response :success
    assert_equal [REPO], response.parsed_body['affected_repository_urls']
    get lookup_api_v1_advisories_url, params: {cpe: "#{PRODUCT}:12.10:*:*:*:*:*:*:*"}, as: :json
    assert_response :success
    assert_empty response.parsed_body
  end

  test 'Anchore replaces the NVD range and records its origin until the correction disappears' do
    nvd = { nodes: [{ cpeMatch: [@match.merge(versionEndExcluding: '12.22')] }] }
    override = { nodes: [{ cpeMatch: [@match] }] }
    stub_feed([entry(CVE, [nvd])])
    stub_anchore(CVE => { configurations: [override] })
    sync(1)
    assert_equal 'anchore', @advisory.nvd_repository_links.sole.configurations.sole['source']
    lookup_version = lambda do |version|
      get lookup_api_v1_advisories_url, params: { purl: "pkg:generic/postgresql@#{version}" }, as: :json
      assert_response :success
      response.parsed_body.pluck('uuid')
    end
    assert_equal [@advisory.uuid], lookup_version.call('12.20')
    assert_empty lookup_version.call('12.21')
    stub_request(:get, NvdRepositoryLink::AnchoreOverrides::URL).to_return(status: 500)
    assert_raises(PatchIndex::Http::Error) { Rake::Task['nvd:sync_repository_links'].execute }
    assert_empty lookup_version.call('12.21')
    stub_anchore(CVE => { references: [] })
    sync(1)
    assert_equal [@advisory.uuid], lookup_version.call('12.21')
    stub_anchore(CVE => { configurations: [] })
    sync(0)
    assert_empty lookup
  end

  test 'an incomplete refresh retains links and a complete correction removes only NVD evidence' do
    osv_repo = 'https://github.com/example/downstream'
    @advisory.update_column(:affected_repository_urls, [osv_repo])
    stub_feed([entry(CVE)])
    sync(1)
    stub_feed([entry(CVE)], total: 2)
    assert_raises(IOError) { Rake::Task['nvd:sync_repository_links'].execute }
    assert_equal [osv_repo, REPO], lookup.sole['affected_repository_urls']
    stub_feed([entry(CVE, [])])
    sync(0)
    assert_empty lookup
    assert_equal [osv_repo], lookup(osv_repo).sole['affected_repository_urls']
  end

  test 'withdrawal and loss of the reviewed SCANOSS mapping remove the inferred match' do
    stub_feed([entry(CVE)])
    sync(1)
    @advisory.update_column(:withdrawn_at, Time.current)
    assert_empty lookup
    @advisory.update_column(:withdrawn_at, nil)
    @mapping.update!(purls: ['pkg:github/stnoonan/spnego-http-auth-nginx-module'])
    sync(0)
    assert_empty lookup
    assert_empty lookup('https://github.com/stnoonan/spnego-http-auth-nginx-module')
  end
end
