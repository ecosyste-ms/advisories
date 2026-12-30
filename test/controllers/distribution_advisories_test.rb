require 'test_helper'
require 'rubygems/package'
require 'zlib'

class DistributionAdvisoriesTest < ActionDispatch::IntegrationTest
  test 'VuXML package links preserve epochs, skip base system entries and handle cancellations' do
    create(:registry, name: 'freebsd-14-amd64', ecosystem: 'freebsd')
    create(:package, ecosystem: 'freebsd', name: 'firefox', last_synced_at: Time.current,
      version_numbers: %w[1.1,2 1.0_2,2 1.0_1,2 2.0,1])
    source = create(:source, kind: 'freebsd')
    xml = <<~XML
      <vuxml xmlns="http://www.vuxml.org/apps/vuxml-1">
        <vuln vid="abcd">
          <topic>Browser update</topic>
          <affects>
            <package><name>FreeBSD</name><name>FreeBSD-kernel</name><range><lt>12</lt></range></package>
            <package><name>firefox</name><name>firefox-esr</name>
              <range><ge>1.0,2</ge><lt>1.0_2,2</lt></range>
              <range><eq>1.1,2</eq></range>
            </package>
          </affects>
          <references><cvename>CVE-2024-12345</cvename></references>
          <dates><entry>2024-03-01</entry><modified>2024-03-02</modified></dates>
        </vuln>
      </vuxml>
    XML
    cancelled = '<vuxml><vuln vid="abcd"><cancelled/></vuln></vuxml>'
    stub_request(:get, Sources::Freebsd::FEED).to_return({ body: xml }, { body: xml },
      { body: xml.sub('Browser update', 'Corrected title') }, { body: cancelled })

    Sidekiq::Testing.fake! do
      assert_equal 1, source.sync_advisories
      advisory = source.advisories.sole
      assert_equal ['firefox', 'firefox-esr'], advisory.packages.pluck('package_name')
      assert_includes advisory.identifiers, 'CVE-2024-12345'
      assert_equal Date.new(2024, 3, 2), advisory.updated_at.to_date
      get advisory_path(advisory)
      assert_response :success
      assert_select 'a[href="https://packages.ecosyste.ms/registries/freebsd-14-amd64/packages/firefox"]'
      assert_select 'h4', text: 'All affected versions'
      assert_select 'p', text: '1.0_1,2, 1.1,2'
      filters = { ecosystem: 'freebsd', package_name: 'firefox' }
      get api_v1_advisories_path, params: filters.merge(version: '1.0_1,2'), as: :json
      assert_response :success
      package = response.parsed_body.sole.fetch('packages').first
      assert_equal '>= 1.0,2, < 1.0_2,2', package['versions'].first['vulnerable_version_range']
      assert_equal %w[1.0_1,2 1.1,2], package.fetch('affected_versions')
      assert_equal %w[2.0,1 1.0_2,2], package.fetch('unaffected_versions')
      get api_v1_advisories_path, params: filters.merge(version: '1.0_2,2'), as: :json
      assert_response :success
      assert_empty response.parsed_body
      get api_v1_advisories_path, params: filters.merge(version: '1.0_1,bad'), as: :json
      assert_response :bad_request
      exported = Osv::VulnerabilityTransformer.new(advisory).transform[:affected].first
      assert_equal [{ introduced: '1.0,2' }, { fixed: '1.0_2,2' }], exported[:ranges].sole[:events]
      assert_equal ['1.1,2'], exported[:versions]

      assert_equal 0, source.sync_advisories
      assert_equal 1, source.sync_advisories
      assert_equal 'Corrected title', advisory.reload.title
      assert_equal 1, source.sync_advisories
      assert advisory.reload.withdrawn_at
    end
  end

  test 'Gentoo package lookup respects exceptions for backported revisions' do
    create(:registry, name: 'gentoo-portage', ecosystem: 'gentoo')
    create(:package, ecosystem: 'gentoo', name: 'sys-libs/glibc', last_synced_at: Time.current,
      version_numbers: %w[2.42-r1 2.42-r2 2.43-r7 2.43-r8])
    source = create(:source, kind: 'gentoo')
    xml = <<~XML
      <glsa id="202612-01">
        <title>glibc update</title><announced>2026-12-29</announced><revised>2026-12-29</revised>
        <impact type="high"/><references><uri link="https://example.org/">CVE-2024-12345</uri></references>
        <affected><package name="sys-libs/glibc" arch="*">
          <unaffected range="ge">2.43-r8</unaffected>
          <unaffected range="rge">2.42-r2</unaffected>
          <vulnerable range="lt">2.43-r8</vulnerable>
        </package></affected>
      </glsa>
    XML
    archive = StringIO.new
    Gem::Package::TarWriter.new(archive) do |tar|
      tar.add_file_simple('glsa-master/glsa-202612-01.xml', 0644, xml.bytesize) { |file| file.write(xml) }
    end
    stub_request(:get, Sources::Gentoo::FEED).to_return(body: Zlib.gzip(archive.string))

    Sidekiq::Testing.fake! do
      assert_equal 1, source.sync_advisories
      advisory = source.advisories.sole
      assert_equal 'HIGH', advisory.severity
      assert_includes advisory.identifiers, 'CVE-2024-12345'
      get advisory_path(advisory)
      assert_response :success
      assert_select 'a[href="https://packages.ecosyste.ms/registries/gentoo-portage/packages/sys-libs/glibc"]'
      params = { ecosystem: 'gentoo', package_name: 'sys-libs/glibc' }
      get api_v1_advisories_path, params: params.merge(version: '2.43-r7'), as: :json
      assert_response :success
      package = response.parsed_body.sole.fetch('packages').sole
      assert_equal %w[2.42-r1 2.43-r7], package['affected_versions']
      assert_equal %w[2.42-r2 2.43-r8], package['unaffected_versions']
      get api_v1_advisories_path, params: params.merge(version: '2.42-r2'), as: :json
      assert_response :success
      assert_empty response.parsed_body
      assert_equal 0, source.sync_advisories
    end
  end
end
