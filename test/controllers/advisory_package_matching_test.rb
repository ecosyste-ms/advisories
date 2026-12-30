require "test_helper"

class AdvisoryPackageMatchingTest < ActionDispatch::IntegrationTest
  setup do
    source = create(:source)
    @advisory = create(:advisory, source: source, packages: [
      { "ecosystem" => "npm", "package_name" => "jquery", "versions" => [] },
      { "ecosystem" => "rubygems", "package_name" => "jquery-rails", "versions" => [] }
    ])
  end

  test "API requires ecosystem and name on the same package before pagination" do
    get api_v1_advisories_url, params: { ecosystem: "rubygems", package_name: "jquery", per_page: 1 }, as: :json
    assert_response :success
    assert_empty response.parsed_body
    assert_equal "0", response.headers["total-count"]

    get api_v1_advisories_url, params: { ecosystem: "RubyGems", package_name: "JQUERY-RAILS" }, as: :json
    assert_response :success
    assert_equal [@advisory.uuid], response.parsed_body.pluck("uuid")
  end

  test "API matches stored mixed-case names whatever the case of the query" do
    mixed = create(:advisory, source: @advisory.source, packages: [
      { "ecosystem" => "nuget", "package_name" => "Newtonsoft.Json", "versions" => [] }
    ])

    %w[newtonsoft.json Newtonsoft.Json NEWTONSOFT.JSON].each do |name|
      get api_v1_advisories_url, params: { ecosystem: "nuget", package_name: name }, as: :json
      assert_response :success
      assert_equal [mixed.uuid], response.parsed_body.pluck("uuid")
    end

    get api_v1_advisories_url, params: { ecosystem: "nuget", package_name: "newtonsoft" }, as: :json
    assert_response :success
    assert_empty response.parsed_body
  end

  test "Ubuntu lookups combine exact and mixed-case names without crossing package boundaries" do
    package = { "ecosystem" => "ubuntu", "package_name" => "linux-oem-6.11", "versions" => [] }
    exact = create(:advisory, packages: [package])
    mixed = create(:advisory, packages: [package.merge("package_name" => "Linux-OEM-6.11")])
    create(:advisory, packages: [
      package.merge("package_name" => "linux-oem-6-11"),
      package.merge("ecosystem" => "debian")
    ])

    get api_v1_advisories_url, params: { ecosystem: "Ubuntu", package_name: "LINUX-OEM-6.11" }, as: :json
    assert_response :success
    assert_equal "2", response.headers["total-count"]
    assert_equal [exact.uuid, mixed.uuid].sort, response.parsed_body.pluck("uuid").sort

    get ecosystem_package_url("ubuntu", "linux-oem-6.11")
    assert_response :success
    assert_select ".listing__title .listing__meta", count: 2
    [exact, mixed].each { |record| assert_select ".listing__meta", text: record.uuid }
  end

  test "PyPI names match across dots, hyphens, underscores and case" do
    Package.insert_all!([{ ecosystem: "pypi", name: "plone.restapi", created_at: Time.current, updated_at: Time.current }])
    record = Package.find_by!(name: "plone.restapi")
    stored = { "ecosystem" => "pypi", "package_name" => "Plone.RestAPI", "versions" => [{ "vulnerable_version_range" => "< 2.0.0" }] }
    pypi = create(:advisory, source: @advisory.source, packages: [stored])
    create(:advisory, source: @advisory.source, packages: [stored.merge("ecosystem" => "npm")])
    assert_equal 1, Package.where(ecosystem: "pypi").count

    %w[plone.restapi plone-restapi Plone_RestAPI plone._-restapi].each do |name|
      get api_v1_advisories_url, params: { ecosystem: "pypi", package_name: name }, as: :json
      assert_equal [pypi.uuid], response.parsed_body.pluck("uuid")
      get lookup_api_v1_advisories_url, params: { purl: "pkg:pypi/#{name}@1.5.0" }, as: :json
      assert_equal [pypi.uuid], response.parsed_body.pluck("uuid")
      assert_equal record, Package.find_by_identity("pypi", name)
    end
    get lookup_api_v1_advisories_url, params: { purl: "pkg:pypi/plone.restapi@2.0.0" }, as: :json
    assert_empty response.parsed_body

    get api_v1_advisories_url, params: { ecosystem: "npm", package_name: "plone-restapi" }, as: :json
    assert_empty response.parsed_body
    assert_nil Package.find_by_identity("npm", "plone-restapi")
  end

  test "a literal plus in a PURL version is read as a plus" do
    deb = create(:advisory, source: @advisory.source, packages: [
      { "ecosystem" => "debian", "package_name" => "libwidget", "versions" => [{ "vulnerable_version_range" => "< 1.2-3+deb12u2" }] }
    ])

    get lookup_api_v1_advisories_url, params: { purl: "pkg:deb/debian/libwidget@1.2-3+deb12u1" }, as: :json
    assert_response :success
    assert_equal [deb.uuid], response.parsed_body.pluck("uuid")
    get lookup_api_v1_advisories_url, params: { purl: "pkg:deb/debian/libwidget@1.2-3+deb12u2" }, as: :json
    assert_response :success
    assert_empty response.parsed_body
  end

  test "API preserves ecosystem-only and name-only filters" do
    [{ ecosystem: "rubygems" }, { package_name: "JQUERY" }].each do |filters|
      get api_v1_advisories_url, params: filters, as: :json
      assert_response :success
      assert_equal [@advisory.uuid], response.parsed_body.pluck("uuid")
    end
  end

  test "PURL lookup requires ecosystem and name on the same package" do
    get lookup_api_v1_advisories_url, params: { purl: "pkg:gem/jquery" }, as: :json
    assert_response :success
    assert_empty response.parsed_body

    get lookup_api_v1_advisories_url, params: { purl: "pkg:gem/jquery-rails" }, as: :json
    assert_response :success
    assert_equal [@advisory.uuid], response.parsed_body.pluck("uuid")
  end

  test "OSV package and PURL queries require ecosystem and name on the same package" do
    [{ package: { ecosystem: "RubyGems", name: "jquery" } }, { purl: "pkg:gem/jquery" }].each do |query|
      post osv_query_url, params: query, as: :json
      assert_response :success
      assert_empty response.parsed_body.fetch("vulns")
    end

    [{ package: { ecosystem: "RubyGems", name: "JQUERY-RAILS" } }, { purl: "pkg:gem/jquery-rails" }].each do |query|
      post osv_query_url, params: query, as: :json
      assert_response :success
      assert_equal [@advisory.uuid], response.parsed_body.fetch("vulns").pluck("id")
    end
  end

  test "OSV batch queries match each package within its ecosystem" do
    post osv_querybatch_url, params: { queries: [{ package: { ecosystem: "RubyGems", name: "jquery" } }, { purl: "pkg:gem/jquery-rails" }] }, as: :json
    assert_response :success
    results = response.parsed_body.fetch("results")
    assert_empty results.first.fetch("vulns")
    assert_equal [@advisory.uuid], results.last.fetch("vulns").pluck("id")
  end

  test "package page and ecosystem filters exclude cross-package matches" do
    get ecosystem_package_url("rubygems", "jquery")
    assert_response :success
    assert_empty assigns(:advisories)

    get ecosystem_url("rubygems"), params: { package_name: "jquery" }
    assert_response :success
    assert_empty assigns(:advisories)

    get ecosystem_package_url("rubygems", "jquery-rails")
    assert_response :success
    assert_equal [@advisory.id], assigns(:advisories).map(&:id)
  end

  test "package advisory counts exclude matches from another ecosystem" do
    package = create(:package, ecosystem: "rubygems", name: "jquery")
    package.update_advisories_count
    assert_equal 0, package.reload.advisories_count
  end
end
