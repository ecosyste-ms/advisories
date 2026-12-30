require "test_helper"

class PackageAdvisoryPagesTest < ActionDispatch::IntegrationTest
  setup do
    @path = ecosystem_package_path("ubuntu", "linux-azure-6.11")
    @package = { ecosystem: "ubuntu", package_name: "linux-azure-6.11", versions: [] }
    @source = create(:source)
  end

  def insert_advisories(dates)
    Advisory.insert_all!(dates.each_with_index.map do |date, i|
      { source_id: @source.id, uuid: "kernel-#{i}", packages: [@package], severity: "HIGH",
        published_at: date, epss_percentage: i.to_f / dates.size }
    end)
  end

  def visible_ids
    assert_response :success
    css_select(".listing__meta").map { |node| node.text.strip }
  end

  test "kernel pages cross date gaps and tied dates in both directions" do
    insert_advisories([nil, 2.years.ago] + [1.day.ago] * 101)
    get @path, params: { severity: "high" }
    first = visible_ids
    assert_equal (3..102).to_a.reverse.map { |i| "kernel-#{i}" }, first
    assert_select 'a[rel=prev]', count: 0

    get css_select('a[rel=next]').sole["href"]
    assert_equal %w[kernel-2 kernel-1 kernel-0], visible_ids
    assert_select 'a[rel=next]', count: 0
    assert_select 'a.dropdown-item[href*="after="]', count: 0
    assert_select 'link[type="application/atom+xml"][href*="after="]', count: 0
    get css_select('a[rel=prev]').sole["href"]
    assert_equal first, visible_ids
  end

  test "a sparse week expands to a month and returning to the first page loads it once" do
    insert_advisories([14.days.ago] * 100 + [2.days.ago] + [1.day.ago] * 100)
    get @path
    first = visible_ids
    loads = /SELECT "advisories"\.\* FROM "advisories"/

    assert_queries_match(loads, count: 2) do
      get css_select('a[rel=next]').sole["href"]
    end
    assert_equal (1..100).to_a.reverse.map { |i| "kernel-#{i}" }, visible_ids
    assert_select 'a[rel=next]', count: 1

    assert_queries_match(loads, count: 1) do
      get css_select('a[rel=prev]').sole["href"]
    end
    assert_equal first, visible_ids
    assert_select 'a[rel=prev]', count: 0
  end

  test "undated results and ascending scores have stable cursors" do
    insert_advisories([nil] * 101)
    get @path
    first = visible_ids
    get css_select('a[rel=next]').sole["href"]
    assert_equal ["kernel-0"], visible_ids
    get css_select('a[rel=prev]').sole["href"]
    assert_equal first, visible_ids

    get @path, params: { sort: "epss_percentage", order: "asc" }
    assert_equal "kernel-0", visible_ids.first
    get css_select('a[rel=next]').sole["href"]
    assert_equal ["kernel-100"], visible_ids
  end

  test "potential tab excludes direct and withdrawn matches while the feed combines both tabs" do
    package = create(:package, ecosystem: "ubuntu", name: "linux-azure-6.11")
    direct = create(:advisory, packages: [@package])
    potential = create(:advisory)
    [direct, potential, create(:advisory, withdrawn_at: Time.current)].each do |record|
      create(:related_package, package: package, advisory: record)
    end

    get @path
    assert_equal [direct.uuid], visible_ids
    get css_select('a.nav-link[href*="tab=potential"]').sole["href"]
    assert_equal [potential.uuid], visible_ids
    get css_select('link[type="application/atom+xml"]').sole["href"]
    assert_response :success
    assert_equal [direct, potential].map { |a| advisory_url(a) }.sort,
      Nokogiri::XML(response.body).remove_namespaces!.xpath("//entry/id").map(&:text).sort
  end
end
