require "test_helper"

class Api::V1::AdvisoriesControllerTest < ActionDispatch::IntegrationTest
  setup do
    @source = create(:source)
    @advisory = create(:advisory, 
      source: @source, 
      packages: [
        {
          "ecosystem" => "npm",
          "package_name" => "lodash",
          "versions" => [
            {"vulnerable_version_range" => "< 4.17.21"}
          ]
        }
      ]
    )
  end

  test "bulk results keep package URLs scoped to the distribution and ranges scoped to the advisory" do
    package = { "ecosystem" => "ubuntu", "package_name" => "openssl", "versions" => [] }
    first = create(:advisory, source: @source, packages: [package, package.merge("ecosystem" => "debian")])
    ranges = [{ "vulnerable_version_range" => "< 1:3.0" }]
    second = create(:advisory, source: @source, packages: [package.merge("versions" => ranges)])

    get api_v1_advisories_url, params: { ecosystem: "ubuntu", per_page: 1000 }, as: :json
    assert_response :success
    results = response.parsed_body.index_by { |row| row.fetch("uuid") }
    packages = results.fetch(first.uuid).fetch("packages")
    assert_equal %w[pkg:deb/ubuntu/openssl pkg:deb/debian/openssl], packages.pluck("purl")
    assert_empty packages.first.fetch("versions")
    other = results.fetch(second.uuid).fetch("packages").first
    assert_equal "pkg:deb/ubuntu/openssl", other.fetch("purl")
    assert_equal ranges, other.fetch("versions")
  end

  test "should filter a distribution package by a version with an epoch and a tilde, using Debian ordering" do
    ubuntu = create(:advisory, source: @source, packages: [{ "ecosystem" => "ubuntu", "package_name" => "openssl",
      "versions" => [{ "vulnerable_version_range" => "< 1:3.0" }] }])

    get api_v1_advisories_url, params: { ecosystem: 'ubuntu', package_name: 'openssl', version: '1:3.0~rc1-1' }, as: :json
    assert_response :success
    assert_equal [ubuntu.uuid], response.parsed_body.pluck('uuid')

    get api_v1_advisories_url, params: { ecosystem: 'ubuntu', package_name: 'openssl', version: '1:3.0-1' }, as: :json
    assert_response :success
    assert_empty response.parsed_body

    get api_v1_advisories_url, params: { ecosystem: 'npm', package_name: 'lodash', version: '1.0~rc1' }, as: :json
    assert_response :bad_request
  end

  test "should look up a distribution package by its deb PURL and return that PURL" do
    ubuntu = create(:advisory, source: @source, packages: [{ "ecosystem" => "ubuntu", "package_name" => "openssl",
      "versions" => [{ "vulnerable_version_range" => "< 1:3.0" }] }])

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:deb/ubuntu/openssl' }, as: :json
    assert_response :success
    assert_equal [ubuntu.uuid], response.parsed_body.pluck('uuid')
    assert_equal 'pkg:deb/ubuntu/openssl', response.parsed_body.first.dig('packages', 0, 'purl')

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:deb/ubuntu/openssl@1%3A3.0-1' }, as: :json
    assert_empty response.parsed_body
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:deb/debian/openssl' }, as: :json
    assert_empty response.parsed_body
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:deb/raspbian/openssl' }, as: :json
    assert_response :bad_request
  end

  test "should look up an opam package by PURL with a tilde version" do
    opam = create(:advisory, source: @source, packages: [{ "ecosystem" => "opam", "package_name" => "ocaml",
      "versions" => [{ "vulnerable_version_range" => ">= 5.0.0~alpha1, < 5.0.1" }] }])

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:opam/ocaml@5.0.0~beta1' }, as: :json
    assert_response :success
    assert_equal [opam.uuid], response.parsed_body.pluck('uuid')
    assert_equal 'pkg:opam/ocaml', response.parsed_body.first.dig('packages', 0, 'purl')

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:opam/ocaml@5.0.1' }, as: :json
    assert_empty response.parsed_body
  end

  test "RustSec notices retain their label alongside GitHub aliases without a CVE" do
    source = create(:source, kind: 'osv')
    github = create(:advisory, source: @source, identifiers: ['GHSA-vfv3-9w6v-23jp'],
      packages: [{ ecosystem: 'cargo', package_name: 'typemap', versions: [{ vulnerable_version_range: '>= 0' }] }])
    entry = { id: 'RUSTSEC-2019-0039', aliases: github.identifiers, modified: '2026-11-01T00:00:00Z',
      affected: [{ package: { ecosystem: 'crates.io', name: 'typemap' }, database_specific: { informational: 'unmaintained' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }] }] }] }
    Sidekiq::Testing.fake! { source.source_instance.import_records([entry]) }

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:cargo/typemap@0.3.3' }, as: :json
    assert_response :success
    results = response.parsed_body.index_by { |row| row.fetch('uuid') }
    assert_equal 'unmaintained', results.fetch(entry[:id]).dig('packages', 0, 'informational')
    assert_not results.fetch(github.uuid).fetch('packages').sole.key?('informational')
  end

  test "RustSec ranges filter OSV queries and shared CVEs deduplicate in package lookups" do
    source = create(:source, kind: 'osv')
    aliases = %w[CVE-2018-25023 GHSA-55m5-whcv-c49c GHSA-66p5-j55p-32r9]
    create(:advisory, source: @source, identifiers: aliases.first(2),
      packages: [{ ecosystem: 'cargo', package_name: 'smallvec', versions: [{ vulnerable_version_range: '< 0.6.13' }] }])
    crate = { ecosystem: 'crates.io', name: 'smallvec' }
    entry = { id: 'RUSTSEC-2018-0018', aliases: aliases, modified: '2026-11-01T00:00:00Z',
      affected: [{ package: crate, database_specific: { informational: 'unsound' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }, { fixed: '0.6.13' }] }] }] }
    Sidekiq::Testing.fake! { source.source_instance.import_records([entry]) }

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:cargo/smallvec@0.6.12' }, as: :json
    assert_response :success
    assert_includes response.parsed_body.sole.fetch('identifiers'), aliases.first

    post osv_query_url, params: { package: crate, version: '0.6.12' }, as: :json
    assert_response :success
    rustsec = response.parsed_body.fetch('vulns').find { |row| row['id'] == entry[:id] }
    assert_equal 'unsound', rustsec.dig('affected', 0, 'database_specific', 'informational')
    post osv_query_url, params: { package: crate, version: '0.6.13' }, as: :json
    assert_response :success
    assert_not_includes response.parsed_body.fetch('vulns').pluck('id'), entry[:id]
  end

  test "Go lookups retain the original module path and deduplicate overlapping GitHub advisories by CVE" do
    source = create(:source, kind: 'osv')
    old_path = 'github.com/mholt/caddy'
    new_path = 'github.com/caddyserver/caddy'
    github = create(:advisory, source: @source, identifiers: %w[GHSA-gr7w-x2jp-3xgw CVE-2018-21246],
      packages: [{ ecosystem: 'go', package_name: new_path, versions: [{ vulnerable_version_range: '< 0.10.13' }] }])
    record = { id: 'GO-2020-0043', aliases: %w[CVE-2018-21246 GHSA-gr7w-x2jp-3xgw], modified: '2026-11-01T00:00:00Z',
      affected: [{ package: { ecosystem: 'Go', name: old_path },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.10.13' }] }] }] }
    Sidekiq::Testing.fake! { source.source_instance.import_records([record]) }

    [old_path, new_path].zip([record[:id], github.uuid]).each do |path, uuid|
      get lookup_api_v1_advisories_url, params: { purl: "pkg:golang/#{path}@v0.10.12" }, as: :json
      assert_response :success
      assert_equal [uuid], response.parsed_body.pluck('uuid')
      get lookup_api_v1_advisories_url, params: { purl: "pkg:golang/#{path}@v0.10.13" }, as: :json
      assert_response :success
      assert_empty response.parsed_body
    end

    post osv_query_url, params: { package: { ecosystem: 'Go', name: old_path }, version: '0.10.13' }, as: :json
    assert_response :success
    assert_empty response.parsed_body.fetch('vulns')

    github.update!(packages: github.packages + [github.packages.first.merge('package_name' => old_path)])
    get lookup_api_v1_advisories_url, params: { purl: "pkg:golang/#{old_path}" }, as: :json
    assert_response :success
    assert_includes response.parsed_body.sole.fetch('identifiers'), 'CVE-2018-21246'
  end

  test "Go symbols and platforms stay with their own ranges when a module appears twice" do
    source = create(:source, kind: 'osv')
    package = { name: 'stdlib', ecosystem: 'Go' }
    first = { ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.20.11' }] }],
      ecosystem_specific: { imports: [{ path: 'path/filepath', symbols: %w[Abs join], goos: ['windows'] }] } }
    second = { ranges: [{ type: 'SEMVER', events: [{ introduced: '1.20.11' }, { fixed: '1.20.12' }] }],
      ecosystem_specific: { imports: [{ path: 'path/filepath', symbols: ['Abs'], goos: ['windows'] }] } }
    entries = [first, second].map { |entry| entry.merge(package: package) }
    record = { id: 'GO-2023-2185', modified: '2026-11-01T00:00:00Z', affected: entries }
    Sidekiq::Testing.fake! { source.source_instance.import_records([record]) }

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:golang/stdlib@1.20.11' }, as: :json
    assert_response :success
    stored = response.parsed_body.sole.fetch('packages').sole
    assert_equal 2, stored.fetch('versions').size
    assert_equal [first, second].as_json, stored.fetch('osv_affected')
    post osv_query_url, params: { package: package, version: '1.20.11' }, as: :json
    assert_response :success
    assert_equal entries.as_json, response.parsed_body.fetch('vulns').sole.fetch('affected')
  end

  test "OSV keeps PyPA attributes alongside the release and Git ranges exactly once" do
    source = create(:source, kind: 'osv')
    entry = { package: { ecosystem: 'PyPI', name: 'orjson' },
      ecosystem_specific: { imports: [{ modules: ['orjson'], attribute: 'loads' }] },
      ranges: [{ type: 'GIT', repo: 'https://github.com/ijl/orjson', events: [{ introduced: '0' }] },
        { type: 'ECOSYSTEM', events: [{ introduced: '2.0.10' }, { last_affected: '3.13.0' }] }] }
    record = { id: 'PYSEC-2026-4403', modified: '2026-12-14T22:30:03Z', affected: [entry] }
    Sidekiq::Testing.fake! { source.source_instance.import_records([record]) }
    get osv_vuln_url(record[:id]), as: :json
    assert_response :success
    assert_equal [entry.as_json], response.parsed_body.fetch('affected')
  end

  test "Git ranges keep repository boundaries, ordered events and optional package context" do
    source = create(:source, kind: 'osv')
    repo = 'https://github.com/ijl/orjson'
    first = { type: 'GIT', repo: repo, events: [{ introduced: '0' }, { last_affected: 'a' }] }
    second = { type: 'GIT', repo: repo, events: [{ introduced: 'b' }, { limit: 'c' }] }
    third = { type: 'GIT', repo: 'https://example.org/other.git', events: [{ introduced: 'd' }, { fixed: 'e' }] }
    package = { ecosystem: 'PyPI', name: 'orjson' }
    record = { id: 'PYSEC-2026-4406', modified: '2026-12-14T22:30:03.312195049Z', affected: [
      { package: package, ranges: [first, second, { type: 'ECOSYSTEM', events: [{ introduced: '3.8.4' }] }] },
      { ranges: [third] }
    ] }
    Sidekiq::Testing.fake! { source.source_instance.import_records([record]) }
    get lookup_api_v1_advisories_url, params: { repository_url: repo }, as: :json
    assert_response :success
    assert_equal [first.merge(package: package), second.merge(package: package), third].as_json,
      response.parsed_body.sole['git_ranges']
    get osv_vuln_url(record[:id]), as: :json
    assert_response :success
    named, unnamed = response.parsed_body.fetch('affected')
    assert_equal package.as_json, named['package']
    assert_equal [first, second].as_json, named['ranges'].select { |range| range['type'] == 'GIT' }
    assert_equal({ 'ranges' => [third.as_json] }, unnamed)
  end

  test "lookup finds each affected Git repository after an OSV sync" do
    source = create(:source, kind: 'osv', metadata: { 'osv_synced' => { 'GIT' => '2026-10-01T00:00:00Z' } })
    id = 'CVE-2021-23017'
    original = create(:advisory, identifiers: [id])
    modified = '2026-10-24T10:30:48.157724505Z'
    repos = %w[https://github.com/nginx/nginx https://github.com/openresty/openresty]
    record = { id: id, modified: modified, published: '2021-06-01T13:15:07.853Z',
      affected: repos.map { |repo| { ranges: [{ type: 'GIT', repo: repo, events: [{ introduced: '0' }] }] } } }
    base = Sources::Osv::BASE_URL
    Sources::Osv::EXPORTS.each_key { |export| stub_request(:get, "#{base}/#{export}/modified_id.csv").to_return(body: '') }
    stub_request(:get, "#{base}/GIT/modified_id.csv").to_return(body: "#{modified},#{id}\n")
    stub_request(:get, "#{base}/GIT/#{id}.json").to_return(body: record.to_json)

    source.sync_advisories

    [*repos, 'https://github.com/NGINX/nginx.git'].each do |repo|
      get lookup_api_v1_advisories_url, params: { repository_url: repo }, as: :json
      assert_response :success
      assert_equal [id], response.parsed_body.pluck('uuid')
      assert_equal repos, response.parsed_body.sole['affected_repository_urls']
    end
    get lookup_api_v1_advisories_url, params: { repository_url: 'https://github.com/nginx/other' }, as: :json
    assert_empty response.parsed_body
    get osv_vuln_url(id), as: :json
    assert_equal original.uuid, response.parsed_body['id']
  end

  test 'repository lookup normalizes supported repository roots and preserves nested paths' do
    repos = %w[https://gitlab.com/group/project https://codeberg.org/group/project https://bitbucket.org/group/project]
    nested = 'https://gitlab.com/Group/Subgroup/Nested.git'
    advisory = create(:advisory, affected_repository_urls: repos + [nested])
    repos.each do |repo|
      get lookup_api_v1_advisories_url, params: { repository_url: repo.sub('group', 'Group') + '.git' }, as: :json
      assert_response :success
      assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
    end
    [repos.first + '/tree/main', nested.downcase].each do |path|
      get lookup_api_v1_advisories_url, params: { repository_url: path }, as: :json
      assert_empty response.parsed_body
    end
    get lookup_api_v1_advisories_url, params: { repository_url: nested }, as: :json
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')
  end

  test 'updated_after includes a confirmed Git removal' do
    source = create(:source, kind: 'osv')
    id = 'EEF-TEST'
    before = 2.days.ago.utc.change(usec: 0)
    advisory = create(:advisory, source: source, uuid: "OSV-#{id}", packages: [], updated_at: before,
      affected_repository_urls: ['https://github.com/erlang/otp'])
    source.update!(metadata: { 'osv_synced' => { 'GIT' => before.iso8601 } })
    create(:advisory, source: source, uuid: 'GIT-other', updated_at: before,
      affected_repository_urls: ['https://github.com/example/other'], osv_cpe_repositories: {})
    Sources::Osv::EXPORTS.each_key { |export| stub_request(:get, "#{Sources::Osv::BASE_URL}/#{export}/modified_id.csv").to_return(body: '') }
    stub_request(:get, "#{Sources::Osv::BASE_URL}/GIT/modified_id.csv").to_return(body: "#{before.iso8601},GIT-other\n")
    stub_request(:get, "https://api.osv.dev/v1/vulns/#{id}").to_return(body: {id: id, modified: 1.day.ago.iso8601, affected: []}.to_json)

    source.sync_advisories
    get api_v1_advisories_url, params: { updated_after: before.iso8601 }, as: :json
    assert_response :success
    row = response.parsed_body.find { |item| item['uuid'] == advisory.uuid }
    assert row
    assert row['withdrawn_at']
    assert_equal [], row['affected_repository_urls']
  end

  test "should get index" do
    get api_v1_advisories_url, as: :json
    assert_response :success
    assert_match /max-age=3600/, response.headers["Cache-Control"]
    assert_match /public/, response.headers["Cache-Control"]
    assert_match /stale-while-revalidate=3600/, response.headers["Cache-Control"]
  end

  test "should reject an unknown sort column with package filters" do
    get api_v1_advisories_url, params: { ecosystem: 'npm', package_name: 'lodash', sort: 'ghsa_id' }, as: :json

    assert_response :bad_request
    assert_equal 'sort must contain valid advisory column names', response.parsed_body['error']
    refute_match /max-age=3600/, response.headers['Cache-Control']
  end

  test "should reject invalid sort directions" do
    get api_v1_advisories_url, params: { sort: 'published_at', order: 'sideways' }, as: :json

    assert_response :bad_request
    assert_equal 'order must contain asc or desc, with at most one direction per sort field', response.parsed_body['error']
  end

  test "should reject structured sort parameters" do
    [{ sort: ['published_at'] }, { sort: { name: 'published_at' } }, { order: ['asc'] }, { order: { direction: 'asc' } }].each do |params|
      get api_v1_advisories_url, params: params, as: :json
      assert_response :bad_request
      assert_equal 'sort and order must be comma-separated strings', response.parsed_body['error']
    end
  end

  test "should reject invalid fields in multi-column sorting" do
    [{ sort: 'published_at,ghsa_id' }, { sort: 'published_at,' },
     { sort: 'published_at', order: 'asc,desc' }, { order: 'asc,' }].each do |params|
      get api_v1_advisories_url, params: params, as: :json
      assert_response :bad_request
    end
  end

  test "should preserve ascending and descending sort order" do
    @advisory.update!(published_at: Time.utc(2026, 1, 1))
    newer = create(:advisory, source: @source, published_at: Time.utc(2026, 1, 2))

    get api_v1_advisories_url, params: { sort: 'published_at', order: 'asc' }, as: :json
    assert_response :success
    assert_equal [@advisory.uuid, newer.uuid], response.parsed_body.map { |advisory| advisory['uuid'] }

    get api_v1_advisories_url, params: { sort: '', order: '' }, as: :json
    assert_response :success
    assert_equal [newer.uuid, @advisory.uuid], response.parsed_body.map { |advisory| advisory['uuid'] }
  end

  test "should sort by multiple columns with normalized directions" do
    @advisory.update!(severity: 'HIGH', published_at: Time.utc(2026, 1, 1))
    newer = create(:advisory, source: @source, severity: 'HIGH', published_at: Time.utc(2026, 1, 2))
    lower = create(:advisory, source: @source, severity: 'LOW', published_at: Time.utc(2026, 1, 3))

    get api_v1_advisories_url, params: { sort: 'severity, published_at', order: ' ASC , DESC ' }, as: :json
    assert_response :success
    assert_equal [newer.uuid, @advisory.uuid, lower.uuid], response.parsed_body.map { |advisory| advisory['uuid'] }

    get api_v1_advisories_url, params: { sort: 'severity,published_at', order: 'asc' }, as: :json
    assert_response :success
    assert_equal [newer.uuid, @advisory.uuid, lower.uuid], response.parsed_body.map { |advisory| advisory['uuid'] }
  end

  test "should filter by ecosystem case-insensitively" do
    create(:advisory, source: @source, packages: [{"ecosystem" => "pypi", "package_name" => "test-pypi", "versions" => []}])
    
    get api_v1_advisories_url, params: { ecosystem: "PyPI" }, as: :json
    assert_response :success
    
    json_response = JSON.parse(response.body)
    assert_equal 1, json_response.length
    assert_equal "pypi", json_response.first["packages"].first["ecosystem"]
  end

  test "should filter by package_name case-insensitively" do
    create(:advisory, source: @source, packages: [{"ecosystem" => "npm", "package_name" => "Express", "versions" => []}])
    
    get api_v1_advisories_url, params: { ecosystem: "npm", package_name: "express" }, as: :json
    assert_response :success
    
    json_response = JSON.parse(response.body)
    assert_equal 1, json_response.length
    assert_equal "Express", json_response.first["packages"].first["package_name"]
  end

  test "should handle combined ecosystem and package_name filters" do
    create(:advisory, source: @source, packages: [{"ecosystem" => "pypi", "package_name" => "apache-airflow", "versions" => []}])
    create(:advisory, source: @source, packages: [{"ecosystem" => "pypi", "package_name" => "django", "versions" => []}])
    create(:advisory, source: @source, packages: [{"ecosystem" => "npm", "package_name" => "apache-airflow", "versions" => []}])
    
    get api_v1_advisories_url, params: { ecosystem: "pypi", package_name: "apache-airflow" }, as: :json
    assert_response :success
    
    json_response = JSON.parse(response.body)
    assert_equal 1, json_response.length
    package = json_response.first["packages"].first
    assert_equal "pypi", package["ecosystem"]
    assert_equal "apache-airflow", package["package_name"]
  end

  test "should get show" do
    get api_v1_advisory_url(@advisory), as: :json
    assert_response :success
    assert_match /max-age=3600/, response.headers["Cache-Control"]
    assert_match /public/, response.headers["Cache-Control"]
    assert response.headers["ETag"].present?
  end

  test "should include api_url and html_url in response" do
    get api_v1_advisory_url(@advisory), as: :json
    assert_response :success

    json_response = JSON.parse(response.body)
    assert json_response.key?("api_url")
    assert json_response.key?("html_url")
    assert_match %r{/api/v1/advisories/#{@advisory.uuid}}, json_response["api_url"]
    assert_match %r{/advisories/#{@advisory.uuid}}, json_response["html_url"]
  end

  test "should include related_packages_url in show response" do
    get api_v1_advisory_url(@advisory), as: :json
    assert_response :success

    json_response = JSON.parse(response.body)
    assert json_response.key?("related_packages_url")
    assert_match %r{/api/v1/advisories/#{@advisory.uuid}/related_packages}, json_response["related_packages_url"]
  end

  test "should get related_packages endpoint with confidence fields" do
    pkg = create(:package, ecosystem: "conda", name: "lodash-conda")
    create(:related_package, advisory: @advisory, package: pkg, name_match: true, repo_fork: true, match_kind: "repo_fork", repo_package_count: 5)

    get related_packages_api_v1_advisory_url(@advisory), as: :json
    assert_response :success

    json_response = JSON.parse(response.body)
    assert_equal 1, json_response.length
    entry = json_response.first
    assert_equal "conda", entry["ecosystem"]
    assert_equal "lodash-conda", entry["name"]
    assert_equal true, entry["name_match"]
    assert_equal true, entry["repo_fork"]
    assert_equal "repo_fork", entry["match_kind"]
    assert_equal 5, entry["repo_package_count"]
  end

  test "should return empty array from related_packages when none exist" do
    get related_packages_api_v1_advisory_url(@advisory), as: :json
    assert_response :success

    json_response = JSON.parse(response.body)
    assert_equal 0, json_response.length
  end

  test "should filter by source" do
    erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")
    create(:advisory, source: erlef_source, packages: [{"ecosystem" => "hex", "package_name" => "phoenix", "versions" => []}])

    get api_v1_advisories_url, params: { source: "erlef" }, as: :json
    assert_response :success

    json_response = JSON.parse(response.body)
    assert_equal 1, json_response.length
    assert_equal "hex", json_response.first["packages"].first["ecosystem"]
  end

  test "should filter by source github" do
    erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")
    create(:advisory, source: erlef_source, packages: [{"ecosystem" => "hex", "package_name" => "phoenix", "versions" => []}])

    get api_v1_advisories_url, params: { source: "github" }, as: :json
    assert_response :success

    json_response = JSON.parse(response.body)
    assert_equal 1, json_response.length
    assert_equal "npm", json_response.first["packages"].first["ecosystem"]
  end

  %w[created updated].each do |timestamp|
    test "should filter by #{timestamp}_after with source and package filters" do
      column = "#{timestamp}_at"
      cutoff = Time.utc(2026, 1, 1)
      @advisory.update!(column => cutoff + 1.second)
      [cutoff - 1.second, cutoff].each do |time|
        create(:advisory, source: @source, packages: @advisory.packages, column => time)
      end
      other_source = create(:source, kind: "erlef")
      create(:advisory, source: other_source, packages: @advisory.packages, column => cutoff + 1.second)
      @source.update_columns(created_at: cutoff - 1.day, updated_at: cutoff - 1.day)

      get api_v1_advisories_url, params: {
        source: "github", ecosystem: "npm", package_name: "lodash",
        "#{timestamp}_after" => cutoff.iso8601
      }, as: :json

      assert_response :success
      assert_equal [@advisory.uuid], response.parsed_body.map { |advisory| advisory["uuid"] }
    end
  end

  test "should get packages" do
    get packages_api_v1_advisories_url, as: :json
    assert_response :success
    assert_match /max-age=3600/, response.headers["Cache-Control"]
    assert_match /public/, response.headers["Cache-Control"]
  end

  context "lookup endpoint" do
    should "return advisories for valid npm PURL" do
      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/lodash@4.17.20" }, as: :json
      
      assert_response :success
      json_response = JSON.parse(response.body)
      
      assert_equal 1, json_response.length
      assert_equal @advisory.uuid, json_response.first["uuid"]
      
      # Check that packages include PURL field
      packages = json_response.first["packages"]
      assert_equal 1, packages.length
      assert_equal "pkg:npm/lodash", packages.first["purl"]
    end

    should "return advisories for valid npm PURL without version" do
      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/lodash" }, as: :json
      
      assert_response :success
      json_response = JSON.parse(response.body)
      
      assert_equal 1, json_response.length
    end

    should "look up purl types that were missing from the ecosystem mapping" do
      {
        "pkg:composer/symfony/http-kernel" => ["packagist", "symfony/http-kernel"],
        "pkg:hex/phoenix" => ["hex", "phoenix"],
        "pkg:pub/http" => ["pub", "http"],
        "pkg:githubactions/actions/checkout" => ["actions", "actions/checkout"],
        "pkg:swift/github.com/vapor/vapor" => ["swift", "github.com/vapor/vapor"]
      }.each do |purl, (ecosystem, name)|
        advisory = create(:advisory, source: @source,
          packages: [{"ecosystem" => ecosystem, "package_name" => name, "versions" => []}])

        get lookup_api_v1_advisories_url, params: { purl: purl }, as: :json

        assert_response :success, purl
        assert_equal [advisory.uuid], response.parsed_body.map { |a| a["uuid"] }, purl
        assert_equal purl, response.parsed_body.first["packages"].first["purl"], purl
      end
    end

    should "return empty advisories for package with no advisories" do
      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/nonexistent" }, as: :json
      
      assert_response :success
      json_response = JSON.parse(response.body)
      
      assert_equal 0, json_response.length
    end

    should "distinguish an evaluated clean version from an unknown package" do
      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/lodash@4.17.21" }, as: :json
      assert_response :success
      assert_empty response.parsed_body
      assert_equal "evaluated", response.headers["X-Lookup-Coverage"]

      get lookup_api_v1_advisories_url, params: { purl: "pkg:deb/debian/postgresql-16@16.13-1.pgdg13+2" }, as: :json
      assert_response :success
      assert_empty response.parsed_body
      assert_equal "none", response.headers["X-Lookup-Coverage"]

      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/lodash@4.17.21" }, headers: { "HTTP_ORIGIN" => "https://example.test" }, as: :json
      assert_response :success
      assert_includes response.headers["Access-Control-Expose-Headers"].to_s, "X-Lookup-Coverage"
    end

    should "scope Julia lookup coverage to the requested uuid with case-folded package names" do
      uuid = "78b55507-aeef-58d4-861c-77aaff3498b1"
      julia = create(:advisory, source: @source, packages: [{
        "ecosystem" => "julia",
        "package_name" => "Gettext_jll",
        "uuid" => uuid,
        "versions" => [{ "vulnerable_version_range" => "< 0.21.0" }]
      }])

      get lookup_api_v1_advisories_url, params: { purl: "pkg:julia/gettext_jll@0.20.1?uuid=#{uuid}" }, as: :json
      assert_response :success
      assert_equal [julia.uuid], response.parsed_body.pluck("uuid")
      assert_equal "evaluated", response.headers["X-Lookup-Coverage"]

      get lookup_api_v1_advisories_url, params: { purl: "pkg:julia/gettext_jll@0.21.0?uuid=#{uuid}" }, as: :json
      assert_response :success
      assert_empty response.parsed_body
      assert_equal "evaluated", response.headers["X-Lookup-Coverage"]

      get lookup_api_v1_advisories_url, params: { purl: "pkg:julia/gettext_jll@0.20.1?uuid=00000000-0000-0000-0000-000000000000" }, as: :json
      assert_response :success
      assert_empty response.parsed_body
      assert_equal "none", response.headers["X-Lookup-Coverage"]

      get lookup_api_v1_advisories_url, params: { purl: "pkg:julia/gettext_jll?uuid=#{uuid}" }, as: :json
      assert_response :success
      assert_equal [julia.uuid], response.parsed_body.pluck("uuid")
      assert_equal "evaluated", response.headers["X-Lookup-Coverage"]

      get lookup_api_v1_advisories_url, params: { purl: "pkg:julia/gettext_jll?uuid=00000000-0000-0000-0000-000000000000" }, as: :json
      assert_response :success
      assert_empty response.parsed_body
      assert_equal "none", response.headers["X-Lookup-Coverage"]
    end

    should "return bad request for missing parameters" do
      get lookup_api_v1_advisories_url, as: :json

      assert_response :bad_request
      json_response = JSON.parse(response.body)

      assert_equal "purl, repository_url or cpe parameter is required", json_response["error"]
    end

    should "return bad request for blank purl parameter" do
      get lookup_api_v1_advisories_url, params: { purl: "" }, as: :json

      assert_response :bad_request
      json_response = JSON.parse(response.body)

      assert_equal "purl, repository_url or cpe parameter is required", json_response["error"]
    end

    should "return advisories for repository_url" do
      create(:advisory,
        source: @source,
        references: ["https://github.com/rails/rails/issues/1"],
        packages: [{"ecosystem" => "rubygems", "package_name" => "rails", "versions" => []}]
      )

      get lookup_api_v1_advisories_url, params: { repository_url: "https://github.com/rails/rails" }, as: :json

      assert_response :success
      json_response = JSON.parse(response.body)

      assert_equal 1, json_response.length
      assert_equal "https://github.com/rails/rails", json_response.first["repository_url"]
    end

    should "return empty advisories for repository_url with no advisories" do
      get lookup_api_v1_advisories_url, params: { repository_url: "https://github.com/foo/bar" }, as: :json

      assert_response :success
      json_response = JSON.parse(response.body)

      assert_equal 0, json_response.length
    end

    should "deduplicate advisories with same CVE for repository_url" do
      erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")

      create(:advisory, source: @source,
        references: ["https://github.com/rails/rails/issues/1"],
        packages: [{"ecosystem" => "rubygems", "package_name" => "rails", "versions" => []}],
        identifiers: ["CVE-2025-9999", "GHSA-test-9999"])

      create(:advisory, source: erlef_source, uuid: "EEF-CVE-2025-9999",
        references: ["https://github.com/rails/rails/issues/1"],
        packages: [{"ecosystem" => "rubygems", "package_name" => "rails", "versions" => []}],
        identifiers: ["CVE-2025-9999", "EEF-CVE-2025-9999"])

      get lookup_api_v1_advisories_url, params: { repository_url: "https://github.com/rails/rails" }, as: :json
      assert_response :success

      json_response = JSON.parse(response.body)
      assert_equal 1, json_response.length
    end

    should "return bad request for invalid purl format" do
      get lookup_api_v1_advisories_url, params: { purl: "invalid-purl" }, as: :json
      
      assert_response :bad_request
      json_response = JSON.parse(response.body)
      
      assert_equal "Invalid PURL format", json_response["error"]
    end

    should "return bad request for unsupported ecosystem" do
      get lookup_api_v1_advisories_url, params: { purl: "pkg:unsupported/package@1.0.0" }, as: :json
      
      assert_response :bad_request
      json_response = JSON.parse(response.body)
      assert_equal "Invalid PURL format", json_response["error"]
    end

    should "handle rubygems ecosystem correctly" do
      create(:advisory, 
        source: @source, 
        packages: [
          {
            "ecosystem" => "rubygems",
            "package_name" => "rails",
            "versions" => [
              {"vulnerable_version_range" => "< 7.0.0"}
            ]
          }
        ]
      )

      get lookup_api_v1_advisories_url, params: { purl: "pkg:gem/rails@6.1.0" }, as: :json
      
      assert_response :success
      json_response = JSON.parse(response.body)
      
      assert_equal 1, json_response.length
    end

    should "handle pypi ecosystem correctly" do
      create(:advisory,
        source: @source,
        packages: [
          {
            "ecosystem" => "pypi",
            "package_name" => "django",
            "versions" => [
              {"vulnerable_version_range" => "< 3.2.0"}
            ]
          }
        ]
      )

      get lookup_api_v1_advisories_url, params: { purl: "pkg:pypi/django@3.1.0" }, as: :json

      assert_response :success
      json_response = JSON.parse(response.body)

      assert_equal 1, json_response.length
    end

    should "deduplicate advisories with same CVE" do
      erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")

      create(:advisory, source: @source,
        packages: [{"ecosystem" => "npm", "package_name" => "test-pkg", "versions" => []}],
        identifiers: ["CVE-2025-1234", "GHSA-test-1234"])

      create(:advisory, source: erlef_source, uuid: "EEF-CVE-2025-1234",
        packages: [{"ecosystem" => "npm", "package_name" => "test-pkg", "versions" => []}],
        identifiers: ["CVE-2025-1234", "EEF-CVE-2025-1234"])

      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/test-pkg" }, as: :json
      assert_response :success

      json_response = JSON.parse(response.body)
      assert_equal 1, json_response.length
    end

    should "include related_advisories in response" do
      erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")

      a1 = create(:advisory, source: @source,
        packages: [{"ecosystem" => "npm", "package_name" => "test-pkg", "versions" => []}],
        identifiers: ["CVE-2025-1234", "GHSA-test-1234"])

      a2 = create(:advisory, source: erlef_source, uuid: "EEF-CVE-2025-1234",
        packages: [{"ecosystem" => "npm", "package_name" => "test-pkg", "versions" => []}],
        identifiers: ["CVE-2025-1234", "EEF-CVE-2025-1234"])

      a1.cache_related_advisories!
      a2.cache_related_advisories!

      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/test-pkg" }, as: :json
      assert_response :success

      json_response = JSON.parse(response.body)
      related = json_response.first["related_advisories"]
      assert_equal 1, related.length
    end

    should "not deduplicate advisories without CVE" do
      create(:advisory, source: @source,
        packages: [{"ecosystem" => "npm", "package_name" => "test-pkg", "versions" => []}],
        identifiers: ["GHSA-aaaa-1111"])

      create(:advisory, source: @source, uuid: "GHSA-bbbb-2222",
        packages: [{"ecosystem" => "npm", "package_name" => "test-pkg", "versions" => []}],
        identifiers: ["GHSA-bbbb-2222"])

      get lookup_api_v1_advisories_url, params: { purl: "pkg:npm/test-pkg" }, as: :json
      assert_response :success

      json_response = JSON.parse(response.body)
      assert_equal 2, json_response.length
    end
  end
end
