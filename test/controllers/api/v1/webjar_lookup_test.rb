require 'test_helper'
require_relative '../../../support/zip_fixture'

class Api::V1::WebjarLookupTest < ActionDispatch::IntegrationTest
  include ZipFixture

  def advisory(ecosystem, name, range)
    create(:advisory, packages: [{ ecosystem: ecosystem, package_name: name,
      versions: [{ vulnerable_version_range: range }] }])
  end

  def lookup(purl)
    get lookup_api_v1_advisories_url, params: { purl: purl }, as: :json
    assert_response :success
    response.parsed_body.pluck('uuid')
  end

  test 'scoped WebJar uses the bundled npm version and keeps direct Maven matches' do
    npm = advisory('npm', '@actions/core', '< 1.10.1')
    advisory('npm', '@actions/core', '>= 1.10.1')
    maven = advisory('maven', 'org.webjars.npm:actions__core', '>= 1.0.0')
    url = "#{Webjar::MIRROR}/actions__core/1.10.2/actions__core-1.10.2.jar"
    root = 'META-INF/resources/webjars/actions__core/1.10.2'
    body = zip("#{root}/node_modules/dep/package.json" => { name: '@actions/core', version: '1.10.2' }.to_json,
               "#{root}/package.json" => { name: '@actions/core', version: '1.10.0' }.to_json)
    stub_request(:get, url).to_return(body: body)
    cache = ActiveSupport::Cache::MemoryStore.new
    Rails.stubs(:cache).returns(cache)

    2.times do
      assert_equal [npm.uuid, maven.uuid].sort, lookup('pkg:maven/org.webjars.npm/actions__core@1.10.2?type=jar').sort
    end
    assert_requested :get, url, times: 1
  end

  test 'a missing or unrelated manifest leaves direct Maven matches available' do
    advisory('npm', 'lodash', '< 5')
    maven = advisory('maven', 'org.webjars.npm:lodash', '>= 4')
    url = "#{Webjar::MIRROR}/lodash/4.17.20/lodash-4.17.20.jar"
    root = 'META-INF/resources/webjars/lodash/4.17.20'
    stub_request(:get, url).to_return({ status: 404 }, { status: 503 },
      { body: zip("#{root}/package.json" => { name: 'another', version: '4.17.20' }.to_json) },
      { body: zip("#{root}/node_modules/lodash/package.json" => { name: 'lodash', version: '4.17.20' }.to_json) })
    4.times do |index|
      assert_equal [maven.uuid], lookup('pkg:maven/org.webjars.npm/lodash@4.17.20')
      assert_includes response.headers['Cache-Control'], 'no-store' if index == 1
    end
  end

  test 'only a versioned npm WebJar with a candidate advisory requires a mirror request' do
    advisory('npm', 'lodash', '< 5')
    %w[pkg:maven/org.webjars/lodash@4.17.20 pkg:maven/org.webjars.npm/lodash
       pkg:maven/org.webjars.npm/lodash@4.17.20?classifier=sources
       pkg:maven/org.webjars.npm/unknown@1.0.0].each do |purl|
      assert_empty lookup(purl)
    end
    assert_empty Webjar.advisories_for(ecosystem: 'maven', namespace: 'org.webjars.npm',
      package_name: 'org.webjars.npm:lodash', version: '../../lodash/4.17.20')
  end
end
