require 'test_helper'
require 'rake'
require_relative '../../../support/nvd_feed_stub'

class Api::V1::GenericPurlLookupTest < ActionDispatch::IntegrationTest
  include NvdFeedStub

  setup do
    load Rails.root.join('lib/tasks/nvd.rake') unless Rake::Task.task_defined?('nvd:sync_repository_links')
    PatchIndex::Http.any_instance.stubs(:sleep)
    @projects = { 'openssl' => ['openssl', 'openssl/openssl'], 'curl' => ['haxx', 'curl/curl'] }
    @projects.each do |name, (vendor, repo)|
      CpeMapping.create!(product_cpe: "cpe:2.3:a:#{vendor}:#{name}", purls: ["pkg:github/#{repo}"])
    end
  end

  def lookup(purl)
    get lookup_api_v1_advisories_url, params: { purl: purl }, as: :json
    assert_response :success
    response.parsed_body.pluck('uuid')
  end

  def criteria(product, version: '*', **bounds)
    { vulnerable: true, criteria: "#{product}:#{version}:*:*:*:*:*:*:*" }.merge(bounds)
  end

  test 'a single yearly feed links unrelated projects and filters their generic PURLs by release' do
    cves = @projects.keys.zip(%w[CVE-2024-6119 CVE-2024-7264]).to_h
    entries = @projects.map do |name, (vendor, _)|
      id = cves.fetch(name)
      create(:advisory, uuid: id)
      criterion = criteria("cpe:2.3:a:#{vendor}:#{name}", versionStartIncluding: '3.1', versionEndExcluding: '3.10')
      { cve: { id: id, configurations: [{ nodes: [{ operator: 'OR', cpeMatch: [criterion] }] }] } }
    end
    request = stub_feed(entries)
    assert_output("Synced 2 NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
    assert_requested request, times: 1
    @projects.each do |name, (_, repo)|
      assert_equal [cves[name]], lookup("pkg:generic/#{name}")
      assert_equal [cves[name]], lookup("pkg:generic/#{name}@3.9")
      assert_empty lookup("pkg:generic/#{name}@3.10")
      assert_equal [cves[name]], lookup("pkg:generic/tool?vcs_url=git%2Bhttps://github.com/#{repo}.git")
      assert_empty lookup("pkg:generic/tool@3.9?vcs_url=git%2Bhttps://github.com/#{repo}.git")
    end
    assert_empty lookup('pkg:generic/curl@3.9?vcs_url=https://github.com/openssl/openssl')
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:generic/curl@3.9?arch=x86' }, as: :json
    assert_response :bad_request
  end

  test 'an upstream version does not establish platform conditions or a sibling product match' do
    product = 'cpe:2.3:a:haxx:curl'
    sibling = 'cpe:2.3:a:haxx:libcurl'
    CpeMapping.create!(product_cpe: sibling, purls: ['pkg:github/curl/curl'])
    id = 'CVE-2024-7264'
    create(:advisory, uuid: id)
    config = { operator: 'AND', nodes: [
      { cpeMatch: [criteria(product)] },
      { cpeMatch: [criteria('cpe:2.3:o:example:os').merge(vulnerable: false)] }
    ] }
    exact = { nodes: [{ cpeMatch: [criteria(product, version: '2.2rc1'), criteria(product, version: '1.0\\~rc1')] }] }
    stub_feed([{ cve: { id: id, configurations: [config, exact, { nodes: [{ cpeMatch: [criteria(sibling)] }] }] } }])
    assert_output("Synced 2 NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
    assert_equal [id], lookup('pkg:generic/curl@2.2rc1')
    assert_equal [id], lookup('pkg:generic/curl@1.0~rc1')
    assert_empty lookup('pkg:generic/curl@2.2')
    assert_equal [id], lookup('pkg:generic/curl')
  end

  test 'a project named differently from its only product matches that product by release' do
    product = 'cpe:2.3:a:apache:http_server'
    CpeMapping.create!(product_cpe: product, purls: ['pkg:github/apache/httpd'])
    id = 'CVE-2024-38476'
    create(:advisory, uuid: id)
    criterion = criteria(product, versionStartIncluding: '2.4.0', versionEndExcluding: '2.4.60')
    stub_feed([{ cve: { id: id, configurations: [{ nodes: [{ cpeMatch: [criterion] }] }] } }])
    assert_output("Synced 1 NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
    assert_equal [id], lookup('pkg:generic/apache@2.4.59')
    assert_empty lookup('pkg:generic/apache@2.4.60')
  end

  test 'products that differ only by vendor all match the project by release' do
    products = %w[cpe:2.3:a:kernel:linux-pam cpe:2.3:a:linux-pam:linux-pam]
    products.each { |product| CpeMapping.create!(product_cpe: product, purls: ['pkg:github/linux-pam/linux-pam']) }
    id = 'CVE-2024-22365'
    create(:advisory, uuid: id)
    criterion = criteria(products.first, versionEndExcluding: '1.6.0')
    stub_feed([{ cve: { id: id, configurations: [{ nodes: [{ cpeMatch: [criterion] }] }] } }])
    assert_output("Synced 1 NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
    assert_equal [id], lookup('pkg:generic/pam@1.5.3')
    assert_empty lookup('pkg:generic/pam@1.6.0')
  end

  test 'lookup coverage distinguishes a mapped project from an unknown project' do
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:generic/curl@3.10' }, as: :json
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:generic/not-a-known-project@1.0' }, as: :json
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'none', response.headers['X-Lookup-Coverage']
  end

  test 'registry ranges require the mapped package, matching published repository and release' do
    mapping = CpeMapping.find('cpe:2.3:a:haxx:curl')
    mapping.update!(purls: mapping.purls + %w[pkg:npm/curl pkg:deb/debian/curl])
    registry = create(:package, name: 'curl', ecosystem: 'npm', repository_url: 'https://github.com/other/project',
      version_numbers: ['1.5.0', '2.0.0'])
    packages = [{ ecosystem: 'npm', package_name: 'curl', versions: [{ vulnerable_version_range: '< 2.0.0' }] }]
    affected = create(:advisory, packages: packages)
    create(:advisory, packages: [packages.first.merge(ecosystem: 'debian')])
    assert_empty lookup('pkg:generic/curl@1.5.0')
    registry.update!(repository_url: 'https://github.com/curl/curl')
    assert_equal [affected.uuid], lookup('pkg:generic/curl@1.5.0')
    assert_empty lookup('pkg:generic/curl@1.1.0')
    assert_empty lookup('pkg:generic/curl@2.0.0')
  end

  test 'an explicit repository resolves a published package release without a Repology name' do
    %w[npm pypi].each do |ecosystem|
      repo = "https://github.com/#{ecosystem}/widget"
      create(:package, ecosystem: ecosystem, name: 'widget', repository_url: repo, version_numbers: ['1.5.0'])
      advisory = create(:advisory, packages: [{ ecosystem: ecosystem, package_name: 'widget',
        versions: [{ vulnerable_version_range: '< 2.0.0' }] }])
      assert_equal [advisory.uuid], lookup("pkg:generic/widget@1.5.0?vcs_url=#{repo}")
      assert_empty lookup("pkg:generic/widget@1.4.0?vcs_url=#{repo}")
    end
  end
end
