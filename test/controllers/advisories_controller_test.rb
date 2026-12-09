require "test_helper"

class AdvisoriesControllerTest < ActionDispatch::IntegrationTest
  setup do
    @source = FactoryBot.create(:source)
    @advisory = FactoryBot.create(:advisory, source: @source, epss_percentage: 0.5, epss_percentile: 75.0)
  end

  test "advisory descriptions preserve GitHub Markdown" do
    markdown = <<~MARKDOWN
      ### Package status

      | Package | Guide |
      | --- | --- |
      | ~~old-name~~ | https://example.org/guide |

      - [x] Published

      First line
      second line

      ```ruby
      puts "ready"
      ```
    MARKDOWN
    @advisory.update!(description: markdown)
    get advisory_url(@advisory)

    assert_response :success
    assert_select 'h3#package-status a[href="#package-status"]'
    assert_select 'table td del', text: 'old-name'
    assert_select 'table td a[href="https://example.org/guide"]', text: 'https://example.org/guide'
    assert_select 'li input[type="checkbox"][checked]'
    assert_select 'p', text: /First line/ do
      assert_select 'br'
    end
    assert_select 'pre[lang="ruby"] code span'
  end

  test "should get index" do
    get advisories_url
    assert_response :success
    assert_equal "max-age=3600, public, stale-while-revalidate=3600", response.headers["Cache-Control"]
  end

  test "index reuses cached severity and pagination counts and lists new advisories" do
    @advisory.update_column(:severity, "high")
    Rails.stubs(:cache).returns(ActiveSupport::Cache::MemoryStore.new)

    get advisories_url
    assert_equal [["high", 1]], assigns(:severities)

    FactoryBot.create(:advisory, source: @source, severity: "high")
    get advisories_url
    assert_equal [["high", 1]], assigns(:severities)
    assert_equal 2, assigns(:advisories).size
    assert_equal 1, assigns(:pagy).count
  end

  test "should handle valid sort parameters" do
    get advisories_url, params: { sort: "epss_percentage", order: "desc" }
    assert_response :success
  end

  test "should handle multiple valid sort parameters" do
    get advisories_url, params: { sort: "epss_percentage,severity", order: "desc,asc" }
    assert_response :success
  end

  test "should sanitize invalid sort parameters to prevent SQL injection" do
    get advisories_url, params: { sort: "epss_percentage'", order: "desc" }
    assert_response :success
  end

  test "should sanitize malicious sort parameters" do
    get advisories_url, params: { sort: "1; DROP TABLE advisories; --", order: "desc" }
    assert_response :success
  end

  test "should handle invalid column names gracefully" do
    get advisories_url, params: { sort: "invalid_column", order: "desc" }
    assert_response :success
  end

  test "should handle invalid order directions gracefully" do
    get advisories_url, params: { sort: "epss_percentage", order: "invalid" }
    assert_response :success
  end


  test "should get recent advisories data" do
    get recent_advisories_data_url
    assert_response :success
    assert_equal "max-age=3600, public, stale-while-revalidate=3600", response.headers["Cache-Control"]
  end

  test "should set cache headers on show" do
    get advisory_url(@advisory)
    assert_response :success
    assert_match /max-age=3600/, response.headers["Cache-Control"]
    assert_match /public/, response.headers["Cache-Control"]
    assert_match /stale-while-revalidate=3600/, response.headers["Cache-Control"]
    assert response.headers["ETag"].present?
  end

  test "should redirect ecosystem filter to ecosystem path" do
    get advisories_url, params: { ecosystem: "pypi" }
    assert_redirected_to ecosystem_path("pypi")
    assert_response :moved_permanently
  end

  test "should redirect ecosystem and package filters to package path" do
    get advisories_url, params: { ecosystem: "npm", package_name: "lodash" }
    assert_redirected_to ecosystem_package_path("npm", "lodash")
    assert_response :moved_permanently
  end

  test "should not redirect if only other filters are present" do
    get advisories_url, params: { severity: "high" }
    assert_response :success
  end

  test "should redirect with legacy name parameter" do
    get advisories_url, params: { ecosystem: "pypi", name: "apache-airflow" }
    assert_redirected_to ecosystem_package_path("pypi", "apache-airflow")
    assert_response :moved_permanently
  end

  test "should redirect package_name without ecosystem if only one package exists" do
    package = FactoryBot.create(:package, name: "typo3/cms", ecosystem: "packagist")
    get advisories_url, params: { package_name: "typo3/cms" }
    assert_redirected_to ecosystem_package_path("packagist", "typo3/cms")
    assert_response :moved_permanently
  end

  test "should not redirect package_name without ecosystem if multiple packages exist" do
    FactoryBot.create(:package, name: "lodash", ecosystem: "npm")
    FactoryBot.create(:package, name: "lodash", ecosystem: "jspm")
    get advisories_url, params: { package_name: "lodash" }
    assert_response :success
  end

  test "should filter by source" do
    erlef_source = FactoryBot.create(:source, kind: "erlef", url: "https://cna.erlef.org")
    FactoryBot.create(:advisory, source: erlef_source)

    get advisories_url, params: { source: "erlef" }
    assert_response :success
  end

  test "should display advisory with no packages and no repository_url" do
    erlef_source = FactoryBot.create(:source, kind: "erlef", name: "Erlef", url: "https://cna.erlef.org")
    FactoryBot.create(:advisory, source: erlef_source, packages: [], repository_url: nil)

    get advisories_url, params: { source: "erlef" }
    assert_response :success
  end

  test "should display advisory with repository_url but no packages" do
    erlef_source = FactoryBot.create(:source, kind: "erlef", name: "Erlef", url: "https://cna.erlef.org")
    Advisory.create!(
      source: erlef_source,
      uuid: "EEF-CVE-2025-TEST",
      title: "Test Advisory",
      packages: [],
      repository_url: "https://github.com/erlang/otp",
      published_at: Time.current,
      severity: "low"
    )

    get advisories_url, params: { source: "erlef" }
    assert_response :success
  end

  test "should show classified related packages with badges" do
    fork_pkg = FactoryBot.create(:package, ecosystem: "conda", name: "requests-fork")
    likely_pkg = FactoryBot.create(:package, ecosystem: "npm", name: "requests-alt", latest_release_number: "3.2.1")
    repackage_pkg = FactoryBot.create(:package, ecosystem: "homebrew", name: "requests")

    FactoryBot.create(:related_package, advisory: @advisory, package: fork_pkg, match_kind: "repo_fork")
    FactoryBot.create(:related_package, advisory: @advisory, package: likely_pkg, match_kind: "likely_fork")
    FactoryBot.create(:related_package, advisory: @advisory, package: repackage_pkg, match_kind: "repackage")

    get advisory_url(@advisory)
    assert_response :success
    assert_select "h3", text: "Potentially Affected Packages"
    assert_select "span.badge.bg-danger", text: "Fork"
    assert_select "span.badge.bg-warning", text: "Likely Fork"
    assert_select "span.badge.bg-info", text: "Repackage"
    assert_select "th", text: "Latest Version"
    assert_select "td", text: "3.2.1"
  end

  test "should not show unknown related packages in main table" do
    unknown_pkg = FactoryBot.create(:package, ecosystem: "npm", name: "some-monorepo-pkg")
    FactoryBot.create(:related_package, advisory: @advisory, package: unknown_pkg, match_kind: "unknown")

    get advisory_url(@advisory)
    assert_response :success
    assert_select "h3", text: "Potentially Affected Packages"
    assert_select "span.badge", text: "Fork", count: 0
    assert_select "span.badge", text: "Likely Fork", count: 0
    assert_select "span.badge", text: "Repackage", count: 0
    assert_select "a[href='#unclassifiedPackages']", text: "1 other package shares this repository"
  end

  test "should show count of unclassified packages when both types exist" do
    fork_pkg = FactoryBot.create(:package, ecosystem: "conda", name: "requests-fork")
    unknown_pkg1 = FactoryBot.create(:package, ecosystem: "npm", name: "monorepo-a")
    unknown_pkg2 = FactoryBot.create(:package, ecosystem: "npm", name: "monorepo-b")

    FactoryBot.create(:related_package, advisory: @advisory, package: fork_pkg, match_kind: "repo_fork")
    FactoryBot.create(:related_package, advisory: @advisory, package: unknown_pkg1, match_kind: "unknown")
    FactoryBot.create(:related_package, advisory: @advisory, package: unknown_pkg2, match_kind: nil)

    get advisory_url(@advisory)
    assert_response :success
    assert_select "span.badge.bg-danger", text: "Fork"
    assert_select "a[href='#unclassifiedPackages']", text: "2 other packages share this repository"
  end

  test "should not show potentially affected packages section when empty" do
    get advisory_url(@advisory)
    assert_response :success
    assert_select "h3", text: "Potentially Affected Packages", count: 0
  end

  test "publication date listings put undated advisories after dated ones" do
    undated = FactoryBot.create(:advisory, source: @source, published_at: nil, severity: nil)
    older = FactoryBot.create(:advisory, source: @source, published_at: 1.year.ago)
    expected = [@advisory, older, undated].map { |advisory| advisory_path(advisory) }

    [advisories_path, ecosystem_path("npm"), ecosystem_package_path("npm", "test-package")].each do |path|
      [{}, { sort: "published_at", order: "desc" }].each do |params|
        get path, params: params
        assert_response :success
        assert_equal expected, css_select(".listing__title a").map { |link| link["href"] }
      end
    end
  end

  test "should render advisory without published_at or severity on show" do
    advisory = FactoryBot.create(:advisory, source: @source, published_at: nil, severity: nil)

    get advisory_url(advisory)
    assert_response :success
  end

  test "should filter by source and show correct advisories" do
    erlef_source = FactoryBot.create(:source, kind: "erlef", url: "https://cna.erlef.org")
    FactoryBot.create(:advisory, source: erlef_source, uuid: "EEF-CVE-2025-0001")

    get advisories_url, params: { source: "github" }
    assert_response :success
    assert_select "a[href*='#{@advisory.uuid}']"
  end

  test "should change the etag when a downstream patch is replaced" do
    advisory = FactoryBot.create(:advisory, source: @source, identifiers: ["CVE-2024-27308"])
    occurrence = FactoryBot.create(:patch_occurrence, advisory_ids: ["CVE-2024-27308"])

    get advisory_url(advisory)
    etag = response.headers["ETag"]
    get advisory_url(advisory), headers: { "If-None-Match" => etag }
    assert_response :not_modified

    occurrence.update!(patch: FactoryBot.create(:patch))
    get advisory_url(advisory), headers: { "If-None-Match" => etag }
    assert_response :success

    etag = response.headers["ETag"]
    occurrence.update!(declaration: { "advisory_evidence" => { "CVE-2024-27308" => ["name"] } })
    get advisory_url(advisory), headers: { "If-None-Match" => etag }
    assert_response :success
  end

  test "description links keep their targets when downstream sections appear" do
    @advisory.update!(description: <<~MARKDOWN)
      [See patches](#downstream-patches)

      ### Downstream Patches
      ### Downstream Releases
      ### Workaround
    MARKDOWN

    get advisory_url(@advisory)
    assert_response :success
    %w[downstream-patches downstream-releases workaround].each do |id|
      assert_select ".page-content h3[id='#{id}'] a[href='##{id}']"
    end
    old_etag = response.headers.fetch('ETag')

    release = create(:patch_release, upstream_ecosystem: 'npm', upstream_package_name: 'test-package')
    create(:patch_occurrence, patch_release: release, advisory_ids: [@advisory.uuid])
    get advisory_url(@advisory), headers: { 'If-None-Match' => old_etag }
    assert_response :success
    %w[downstream-patches downstream-releases].each do |id|
      assert_select "[id='#{id}']", count: 1
      assert_select ".page-content h3[id='description:#{id}'] a[href='#description:#{id}']"
    end
    assert_select ".page-content a[href='#description:downstream-patches']", text: 'See patches'
    assert_select ".page-content h3#workaround a[href='#workaround']"

    get advisory_url(@advisory), headers: { 'If-None-Match' => response.headers.fetch('ETag') }
    assert_response :not_modified
  end

  test "should show an advisory without a description" do
    advisory = FactoryBot.create(:advisory, description: nil)

    get advisory_url(advisory.uuid)
    assert_response :success
  end

end
