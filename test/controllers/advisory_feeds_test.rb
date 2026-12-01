require "test_helper"

class AdvisoryFeedsTest < ActionDispatch::IntegrationTest
  ATOM = { "a" => "http://www.w3.org/2005/Atom" }

  test "discovery links return Atom feeds for the filtered global, ecosystem and package lists" do
    name = "@example/client.atom"
    package = { ecosystem: "npm", package_name: name, versions: [{ vulnerable_version_range: "< 2" }] }
    advisory = create(:advisory, title: "Client & server", packages: [package], published_at: nil)
    create(:advisory, packages: [package], withdrawn_at: Time.current)
    create(:advisory, packages: [package], severity: "low")
    other = create(:advisory, packages: [{ ecosystem: "pypi", package_name: "other", versions: [] }])

    pages = {
      advisories_path(severity: "high", page: 1) => [advisory, other],
      ecosystem_path("npm", severity: "high", match: "direct") => [advisory],
      ecosystem_package_path("npm", name, severity: "high", version: "1.0") => [advisory]
    }
    pages.each do |path, expected|
      get path
      assert_response :success
      link = css_select('head link[rel="alternate"][type="application/atom+xml"]').sole
      refute_includes link["href"], "page="
      get link["href"]
      assert_response :success
      assert_equal "application/atom+xml", response.media_type
      assert_nil assigns(:severities)
      feed = Nokogiri::XML(response.body) { |config| config.strict }
      entries = feed.xpath("/a:feed/a:entry", ATOM)
      assert_equal expected.map(&:title).sort, entries.map { |entry| entry.at_xpath("a:title", ATOM).text }.sort
      assert_equal expected.map { |a| advisory_url(a) }.sort, entries.map { |entry| entry.at_xpath("a:id", ATOM).text }.sort
      assert_equal link["href"], feed.at_xpath('/a:feed/a:link[@rel="self"]', ATOM)["href"]
      assert_equal URI(path).path, URI(feed.at_xpath('/a:feed/a:link[@rel="alternate"]', ATOM)["href"]).path
    end
  end

  test "a package feed redirect retains its version and renders an empty feed" do
    get advisories_path(format: :atom, ecosystem: "npm", package_name: "@example/client.atom", version: "2.0")
    assert_redirected_to ecosystem_package_url("npm", "@example/client.atom", version: "2.0", format: :atom)
    follow_redirect!
    assert_response :success
    feed = Nokogiri::XML(response.body) { |config| config.strict }
    assert feed.at_xpath("/a:feed/a:updated", ATOM)
    assert_empty feed.xpath("/a:feed/a:entry", ATOM)
  end
end
