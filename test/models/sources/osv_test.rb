require 'test_helper'
require_relative '../../support/zip_fixture'

class OsvSourceTest < ActiveSupport::TestCase
  include ZipFixture

  BASE = Sources::Osv::BASE_URL

  setup do
    @source = Source.create!(name: 'OSV', kind: 'osv', url: 'https://osv.dev')
    @osv = Sources::Osv.new(@source, http: PatchIndex::Http.new(interval: 0))
    @debian = record('DEBIAN-CVE-2023-26964', '2026-10-26T18:02:13.076151954Z', upstream: ['CVE-2023-26964'], affected: [
      affected('Debian:12', 'rust-h2', [{ introduced: '0' }, { fixed: '0.3.13-2' }]),
      affected('Debian:13', 'rust-h2', [{ introduced: '0' }, { fixed: '0.3.13-2' }], versions: %w[0.3.13-1 0.3.12-1])
    ])
    @old_release = record('DEBIAN-CVE-2019-0001', '2026-10-01T00:00:00Z', affected: [affected('Debian:11', 'zlib', [{ introduced: '0' }])])
    @ubuntu = record('UBUNTU-CVE-2026-33055', '2026-11-20T06:00:00Z', upstream: ['CVE-2026-33055'],
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }], affected: [
        affected('Ubuntu:24.04:LTS', 'rust-tar', [{ introduced: '0' }]),
        affected('Ubuntu:Pro:24.04:LTS', 'rust-tar', [{ introduced: '0' }, { fixed: '9' }])
      ])
    Sources::Osv::EXPORTS.each_key { |export| publish(export, []) }
    publish('Debian', [@debian, @old_release])
    publish('Ubuntu', [@ubuntu])
  end

  def record(id, modified, affected:, **rest)
    { id: id, modified: modified, published: '2023-04-11T14:15:07Z', details: "Details of #{id}.\nSecond line.",
      references: [{ type: 'ADVISORY', url: "https://security-tracker.debian.org/tracker/#{id}" }], affected: affected, **rest }
  end

  def affected(ecosystem, name, events, versions: [])
    { package: { ecosystem: ecosystem, name: name }, ranges: [{ type: 'ECOSYSTEM', events: events }], versions: versions }
  end

  def publish(export, records)
    index = records.sort_by { |r| r[:modified] }.reverse.map { |r| "#{r[:modified]},#{r[:id]}" }.join("\n")
    stub_request(:get, "#{BASE}/#{export}/modified_id.csv").to_return(body: "#{index}\n")
    @archives ||= {}
    @archives[export] = stub_request(:get, "#{BASE}/#{export}/all.zip")
      .to_return(body: zip(records.to_h { |r| ["#{r[:id]}.json", r.to_json] }))
  end

  test 'the first sync reads each archive and keeps only packages in the tracked release' do
    github = create(:advisory, uuid: 'GSA_h2', identifiers: %w[GHSA-f8vr-r385-rh5r CVE-2023-26964])
    create(:package, ecosystem: 'debian', name: 'rust-h2', version_numbers: %w[0.3.13-1 0.3.13-2 0.4.4-1], last_synced_at: Time.current)

    Sidekiq::Testing.fake! do
      PackageSyncWorker.jobs.clear
      assert_equal 2, @osv.sync_advisories
      assert_equal [%w[debian rust-h2], %w[ubuntu rust-tar]], PackageSyncWorker.jobs.map { |job| job['args'] }.sort
      PackageSyncWorker.jobs.clear
    end

    assert_equal %w[DEBIAN-CVE-2023-26964 UBUNTU-CVE-2026-33055], @source.advisories.order(:uuid).pluck(:uuid)
    debian = @source.advisories.find_by!(uuid: 'DEBIAN-CVE-2023-26964')
    assert_equal %w[DEBIAN-CVE-2023-26964 CVE-2023-26964], debian.identifiers
    package = debian.packages.sole
    assert_equal ['debian', 'rust-h2', [{ 'vulnerable_version_range' => '< 0.3.13-2', 'first_patched_version' => '0.3.13-2' }]],
      package.values_at('ecosystem', 'package_name', 'versions')
    assert_equal [['0.3.13-1'], %w[0.3.13-2 0.4.4-1]], package.values_at('affected_versions', 'unaffected_versions')
    assert_equal 2, @source.reload.advisories_count
    assert debian.affects_version?('debian', 'rust-h2', '0.3.13-1')
    assert_not debian.affects_version?('debian', 'rust-h2', '0.3.13-2')
    assert_equal ['Details of DEBIAN-CVE-2023-26964. Second line.', 'osv', 'https://security-tracker.debian.org/tracker/DEBIAN-CVE-2023-26964'],
      [debian.title, debian.source_kind, debian.url]
    assert_equal [github.uuid], debian.cached_related_advisories.pluck('uuid')
    assert_equal [debian.uuid], github.reload.cached_related_advisories.pluck('uuid')

    ubuntu = @source.advisories.find_by!(uuid: 'UBUNTU-CVE-2026-33055')
    assert_equal [{ 'vulnerable_version_range' => '>= 0', 'first_patched_version' => nil }], ubuntu.packages.sole['versions']
    assert ubuntu.affects_version?('ubuntu', 'rust-tar', '0.4.40-1ubuntu0.1')
    assert_equal ['CRITICAL', 9.8], [ubuntu.severity, ubuntu.cvss_score]
    assert_equal({ 'Debian' => '2026-10-26T18:02:13.076151954Z', 'Ubuntu' => '2026-11-20T06:00:00.000000000Z' }, @source.reload.metadata['osv_synced'])
  end

  test 'OSV only refreshes related packages when the repository or package identity changes' do
    entry = record('OSEC-2026-04', '2026-11-19T10:30:06Z', affected: [
      affected('opam', 'ocaml', [{ introduced: '0' }]),
      { ranges: [{ type: 'GIT', repo: 'https://github.com/ocaml/ocaml', events: [{ introduced: '0' }] }] }
    ])
    Sidekiq::Testing.fake! do
      @osv.import_records([entry])
      assert_no_difference 'RelatedPackagesSyncWorker.jobs.size' do
        assert_equal 1, @osv.import_records([entry.merge(modified: '2026-11-20T00:00:00Z', summary: 'Updated')])
      end
      entry[:affected].first[:package][:name] = 'ocaml-base-compiler'
      assert_difference 'RelatedPackagesSyncWorker.jobs.size', 1 do
        @osv.import_records([entry.merge(modified: '2026-11-21T00:00:00Z')])
      end

      advisory = @source.advisories.find_by!(uuid: entry[:id])
      link = create(:related_package, advisory: advisory)
      @osv.import_records([entry.merge(modified: '2026-11-22T00:00:00Z', affected: entry[:affected].take(1))])
      assert_nil advisory.reload.repository_url
      refute RelatedPackage.exists?(link.id)
    end
  end

  test 'PyPI fills in an unchanged GIT record and either export can refresh it' do
    repo = 'https://github.com/ijl/orjson'
    git = { type: 'GIT', repo: repo, events: [{ introduced: '0' }] }
    release = affected('PyPI', 'orjson', [{ introduced: '3.8.4' }, { last_affected: '3.8.9' },
      { introduced: '3.10.6' }, { last_affected: '3.13.0' }])
    release[:ranges] << git
    entry = record('PYSEC-2026-4406', '2026-12-14T22:30:03.312195049Z', affected: [release])
    Sidekiq::Testing.fake! do
      @osv.import_records([entry.merge(affected: [{ ranges: [git] }])])
      advisory = @source.advisories.find_by!(uuid: entry[:id])
      assert_empty advisory.packages
      publish('PyPI', [entry])
      publish('GIT', [entry])
      @source.sync_advisories
      assert_equal [repo], advisory.reload.affected_repository_urls
      assert advisory.affects_version?('pypi', 'orjson', '3.8.9')
      assert_not advisory.affects_version?('pypi', 'orjson', '3.10.5')
      assert advisory.affects_version?('pypi', 'orjson', '3.10.6')
      assert_equal 0, @osv.reprocess('PyPI')

      %w[GIT PyPI].each_with_index do |export, i|
        entry = entry.merge(modified: "2026-12-1#{5 + i}T00:00:00Z", summary: "Updated by #{export}")
        publish(export, [entry])
        stub_request(:get, "#{BASE}/#{export}/#{entry[:id]}.json").to_return(body: entry.to_json)
        assert_equal 1, @source.sync_advisories
        assert_equal entry[:summary], advisory.reload.title
        assert_equal [repo], advisory.affected_repository_urls
        assert_equal 2, advisory.packages.sole['versions'].size
      end
      assert_equal 0, @source.sync_advisories
    end
  end

  test 'additional PyPA last affected releases do not extend the preceding range' do
    entry = record('PYSEC-2009-14', '2026-11-19T10:30:06Z', affected: [
      affected('PyPI', 'gstreamer-plugins', [{ introduced: '0' }, { last_affected: '0.10.9' },
        { last_affected: '0.10.10' }, { last_affected: '0.10.11' }])
    ])
    publish('PyPI', [entry])
    @source.sync_advisories
    advisory = @source.advisories.find_by!(uuid: entry[:id])
    assert_equal %w[0.10.10 0.10.11], advisory.packages.sole['osv_versions']
    assert_not advisory.affects_version?('pypi', 'gstreamer-plugins', '0.10.12')
  end

  test 'PyPI normalizes names, merges listed releases and skips mirrored records' do
    entry = record('PYSEC-2026-3486', '2026-11-19T10:30:06Z', affected: [
      affected('PyPI', 'mistral', [{ introduced: '20.0.0' }, { fixed: '20.1.1' }]),
      { package: { ecosystem: 'PyPI', name: 'Mistral' }, versions: %w[21.0.0 22.0.0] }
    ])
    range = record('PYSEC-2017-153', entry[:modified], affected: [
      affected('PyPI', 'Limited_Shell', [{ introduced: '0' }, { last_affected: '0.9.16' }])
    ])
    unknown = record('PYSEC-2010-33', entry[:modified], affected: [{ package: { ecosystem: 'PyPI', name: 'zope' } }])
    publish('PyPI', [entry, range, unknown, entry.merge(id: 'GHSA-example'), entry.merge(id: 'MAL-example')])
    @source.sync_advisories
    assert_equal 3, @source.advisories.ecosystem('pypi').count
    assert_equal %w[21.0.0 22.0.0], Advisory.for_package('pypi', 'mistral').sole.packages.sole['osv_versions']
    assert_equal [entry[:id]], Advisory.affecting_version('pypi', 'mistral', '21.0.0').pluck(:uuid)
    assert_empty Advisory.affecting_version('pypi', 'mistral', '20.1.1')
    assert_equal [unknown[:id]], Advisory.for_package('pypi', 'zope').pluck(:uuid)
    assert_empty Osv::QueryService.new(package: unknown[:affected].first[:package], version: '1.0').find_vulnerabilities[:advisories]
    assert_equal [range[:id]], Osv::QueryService.new(purl: 'pkg:pypi/limited.shell@0.9.16').build_scope.pluck(:uuid)
    assert_empty Osv::QueryService.new(purl: 'pkg:pypi/limited-shell@0.9.17').build_scope
  end

  test 'the crates.io sync keeps RustSec notices and skips other advisory sources' do
    crate = { package: { ecosystem: 'crates.io', name: 'libusb' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }, { fixed: '0.3.1-0' }] }],
      database_specific: { informational: 'unmaintained' } }
    entry = record('RUSTSEC-2016-0004', '2026-11-19T10:30:06Z', affected: [crate])
    publish('crates.io', [entry, entry.merge(id: 'GHSA-example'), entry.merge(id: 'MAL-example')])
    @source.sync_advisories

    advisory = @source.advisories.ecosystem('cargo').sole
    assert_equal entry[:id], advisory.uuid
    assert_equal 'unmaintained', advisory.packages.sole['informational']
    assert advisory.affects_version?('cargo', 'libusb', '0.3.0')
    assert_not advisory.affects_version?('cargo', 'libusb', '0.3.1-rc.1')
  end

  test 'the Maven export imports Gradle coordinates and skips GitHub mirrors' do
    entry = record('GRADLE-2019-0002', '2026-11-19T10:30:06Z', affected: [
      affected('Maven', 'org.gradle:gradle-core', [{ introduced: '0' }, { fixed: '5.6' }], versions: ['5.5.1'])
    ])
    publish('Maven', [entry, entry.merge(id: 'GHSA-4cwg-f7qc-6r95')])
    @source.sync_advisories

    assert_equal [entry[:id]], @source.advisories.ecosystem('maven').pluck(:uuid)
    assert_equal [entry[:id]], Advisory.affecting_version('maven', 'org.gradle:gradle-core', '5.5.1').pluck(:uuid)
    assert_empty Advisory.affecting_version('maven', 'org.gradle:gradle-core', '5.6')
  end

  test 'GHC compiler ranges exclude fixed releases and gaps without matching Hackage' do
    entry = record('HSEC-2024-0007', '2026-11-19T10:30:06Z', affected: [
      affected('GHC', 'ghc', [{ introduced: '9.2.4' }, { fixed: '9.2.5' }, { introduced: '9.4.2' }, { fixed: '9.4.3' }],
        versions: %w[9.2.4 9.4.2])
    ])
    ranges_only = record('HSEC-2025-0001', '2026-11-19T10:30:06Z', affected: [
      affected('GHC', 'ghc', [{ introduced: '9.12.1' }, { fixed: '9.12.2' }, { introduced: '9.12.3' }, { fixed: '9.12.4' }])
    ])
    publish('GHC', [entry, ranges_only])
    @source.sync_advisories

    assert_empty @source.advisories.ecosystem('hackage')
    versions = %w[9.2.4 9.2.5 9.4.1 9.4.2 9.4.3 9.12.1 9.12.2 9.12.3 9.12.4]
    matches = versions.to_h do |version|
      query = Osv::QueryService.new(package: { ecosystem: 'GHC', name: 'ghc' }, version: version)
      [version, query.find_vulnerabilities[:advisories].pluck(:uuid)]
    end
    assert_equal({ '9.2.4' => [entry[:id]], '9.4.2' => [entry[:id]],
      '9.12.1' => [ranges_only[:id]], '9.12.3' => [ranges_only[:id]] }, matches.reject { |_, ids| ids.empty? })
  end

  test 'the Go export only imports native IDs on first sync, incremental sync and replay' do
    entry = record('GO-2021-0068', '2026-11-19T10:30:06Z', affected: [
      affected('Go', 'toolchain', [{ introduced: '0' }, { fixed: '1.14.14' }, { introduced: '1.15.0-0' }, { fixed: '1.15.7' }])
    ])
    mirror = entry.merge(id: 'GHSA-example', modified: '2026-11-20T00:00:00Z')
    malware = entry.merge(id: 'MAL-example', modified: '2026-11-21T00:00:00Z')
    publish('Go', [entry, mirror, malware])
    @source.sync_advisories
    assert_equal [entry[:id]], @source.advisories.ecosystem('go').pluck(:uuid)
    toolchain = @source.advisories.find_by!(uuid: entry[:id])
    assert toolchain.affects_version?('go', 'toolchain', '1.15.6')
    assert_not toolchain.affects_version?('go', 'toolchain', '1.14.14')
    assert_not toolchain.affects_version?('go', 'stdlib', '1.15.6')

    library = record('GO-stdlib', '2026-11-19T12:00:00Z', affected: [
      affected('Go', 'stdlib', [{ introduced: '0' }, { fixed: '1.15.7' }])
    ])
    publish('Go', [entry, library, mirror, malware])
    download = stub_request(:get, "#{BASE}/Go/#{library[:id]}.json").to_return(body: library.to_json)
    assert_equal 1, @source.sync_advisories
    assert_requested download, times: 1
    assert_equal 0, @osv.reprocess('Go')
    assert_equal %w[stdlib toolchain], @source.advisories.ecosystem('go').flat_map(&:package_names).sort
    assert_not @source.advisories.exists?(uuid: [mirror[:id], malware[:id]])
  end

  test 'a Go range starting at the beginning of history includes zero-based pseudo-versions' do
    name = 'github.com/shiyanhui/dht'
    version = 'v0.0.0-20201219151056-5a20f3199263'
    create(:package, ecosystem: 'go', name: name, version_numbers: [version], last_synced_at: Time.current)
    entry = record('GO-2020-0040', '2026-11-19T10:30:06Z', affected: [
      { package: { ecosystem: 'Go', name: name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }
    ])
    publish('Go', [entry])
    @source.sync_advisories
    advisory = Advisory.affecting_version('go', name, version).sole
    assert_equal entry[:id], advisory.uuid
    assert_equal [version], advisory.packages.sole['affected_versions']
  end

  test 'the GIT export keeps repository links without importing Go packages from other sources' do
    mirror = record('GHSA-example', '2026-11-19T10:30:06Z', affected: [
      affected('Go', 'example.org/module', [{ introduced: '0' }]),
      { ranges: [{ type: 'GIT', repo: 'https://github.com/example/module' }] }
    ])
    publish('GIT', [mirror])
    @source.sync_advisories
    advisory = @source.advisories.find_by!(uuid: mirror[:id])
    assert_empty advisory.packages
    assert_equal 'https://github.com/example/module', advisory.repository_url
  end

  test 'an opam advisory keeps its repository and compares versions the way opam orders them' do
    opam = record('OSEC-2026-04', '2026-11-19T10:30:06Z', summary: 'Buffer overflow in the parser', aliases: ['CVE-2026-0002'], affected: [
      affected('opam', 'ocaml', [{ introduced: '0' }, { fixed: '4.03.0' }, { introduced: '5.0.0~alpha1' }, { fixed: '5.0.1' }]),
      { ranges: [{ type: 'GIT', repo: 'https://github.com/ocaml/ocaml', events: [{ introduced: '0' }, { fixed: 'abc123' }] }], versions: ['flambda_fork_point'] }
    ])
    publish('opam', [opam])

    Sidekiq::Testing.fake! do
      [PackageSyncWorker, RelatedPackagesSyncWorker].each { |worker| worker.jobs.clear }
      assert_equal 3, @osv.sync_advisories
      advisory = @source.advisories.find_by!(uuid: 'OSEC-2026-04')
      assert_includes PackageSyncWorker.jobs.map { |job| job['args'] }, %w[opam ocaml]
      assert_equal [[advisory.id]], RelatedPackagesSyncWorker.jobs.map { |job| job['args'] }
      [PackageSyncWorker, RelatedPackagesSyncWorker].each { |worker| worker.jobs.clear }
    end

    advisory = @source.advisories.find_by!(uuid: 'OSEC-2026-04')
    assert_equal ['Buffer overflow in the parser', 'https://github.com/ocaml/ocaml', %w[OSEC-2026-04 CVE-2026-0002]],
      [advisory.title, advisory.repository_url, advisory.identifiers]
    package = advisory.packages.sole
    assert_equal ['opam', 'ocaml', ['< 4.03.0', '>= 5.0.0~alpha1, < 5.0.1']],
      [package['ecosystem'], package['package_name'], package['versions'].pluck('vulnerable_version_range')]
    assert advisory.affects_version?('opam', 'ocaml', '5.0.0~beta1')
    assert_not advisory.affects_version?('opam', 'ocaml', '5.0.0~alpha0')
    assert_not advisory.affects_version?('opam', 'ocaml', '4.14.0')
    assert_nil @source.advisories.find_by!(uuid: 'DEBIAN-CVE-2023-26964').repository_url
  end

  test 'archive replay restores skipped packages and explicit releases at the same revision' do
    @osv.sync_advisories
    checkpoint = @source.reload.metadata
    existing = @source.advisories.find_by!(uuid: @debian[:id])
    existing.update_column(:packages, existing.packages.map { |pkg| pkg.except('osv_versions') })
    listed = { package: { ecosystem: 'Debian:13', name: 'rust-h2' }, versions: %w[0.4.0-1 0.4.0-1] }
    standalone = @debian.merge(id: 'DEBIAN-listed', affected: [listed])
    publish('Debian', [standalone, @debian.merge(affected: @debian[:affected] + [listed])])
    assert_equal 0, @osv.sync_advisories
    assert_equal 2, @osv.reprocess('Debian')
    assert_equal 0, @osv.reprocess('Debian')
    assert_equal checkpoint, @source.reload.metadata
    assert_equal 3, @source.advisories_count

    pkg = Package.find_by_identity('debian', 'rust-h2')
    pkg.update!(version_numbers: %w[0.3.13-1 0.4.0-1 0.4.1-1], last_synced_at: Time.current)
    pkg.advisories.each(&:cache_affected_versions!)
    assert_equal %w[0.3.13-1 0.4.0-1], existing.reload.packages.sole['affected_versions']
    assert_equal %w[0.4.1-1], existing.packages.sole['unaffected_versions']
    single = @source.advisories.find_by!(uuid: standalone[:id])
    assert_equal ['0.4.0-1'], single.packages.sole['osv_versions']
    assert_equal ['0.4.0-1'], single.packages.sole['affected_versions']
    assert_equal [existing.id, single.id].sort, Advisory.affecting_version('Debian', 'rust-h2', '0.4.0-1').ids.sort
    assert_equal [existing.id], Advisory.affecting_version('debian', 'rust-h2', '0.3.13-1').ids
    assert_empty Advisory.affecting_version('debian', 'rust-h2', '0.4.1-1')
  end

  test 'replay restores missing relationships only at the matching revision without package jobs' do
    @osv.sync_advisories
    advisory = @source.advisories.find_by!(uuid: @debian[:id])
    advisory.update_column(:osv_relationships, nil)
    publish('Debian', [@debian.merge(modified: '2025-01-01T00:00:00Z')])
    assert_equal 0, @osv.reprocess('Debian')
    assert_nil advisory.reload.osv_relationships

    publish('Debian', [@debian])
    Sidekiq::Testing.fake! do
      assert_no_difference 'PackageSyncWorker.jobs.size' do
        assert_equal 1, @osv.reprocess('Debian')
        assert_equal 0, @osv.reprocess('Debian')
      end
    end
    assert_equal({ 'aliases' => [], 'upstream' => @debian[:upstream] }, advisory.reload.osv_relationships)
  end

  test 'later syncs fetch only the records modified since the last one' do
    @osv.sync_advisories
    assert_equal 0, @osv.sync_advisories
    @archives.slice('Debian', 'Ubuntu').each_value { |archive| assert_requested archive, times: 1 }

    fixed = @debian.merge(modified: '2026-11-23T15:00:06Z', affected: [affected('Debian:13', 'rust-h2', [{ introduced: '0' }, { fixed: '0.3.13-3' }])])
    publish('Debian', [fixed, @old_release])
    single = stub_request(:get, "#{BASE}/Debian/DEBIAN-CVE-2023-26964.json").to_return(body: fixed.to_json)

    assert_equal 1, @osv.sync_advisories
    assert_requested single, times: 1
    assert_requested :get, "#{BASE}/Debian/all.zip", times: 1
    advisory = @source.advisories.find_by!(uuid: 'DEBIAN-CVE-2023-26964')
    assert_equal '< 0.3.13-3', advisory.packages.sole.dig('versions', 0, 'vulnerable_version_range')
    assert_equal 2, @source.advisories.count
  end

  test 'the Git archive fills in repository links on a previously imported package record' do
    repo = 'https://github.com/ocaml/ocaml'
    opam = record('OSEC-2026-04', '2026-11-19T10:30:06Z', affected: [
      affected('opam', 'ocaml', [{ introduced: '0' }, { fixed: '5.0.1' }]),
      { ranges: [{ type: 'GIT', repo: repo }] }
    ])
    publish('opam', [opam])
    @osv.sync_advisories
    advisory = @source.advisories.find_by!(uuid: opam[:id])
    advisory.update_column(:affected_repository_urls, nil)

    publish('GIT', [opam])
    assert_equal 1, @osv.sync_advisories
    assert_equal [repo], advisory.reload.affected_repository_urls
    assert_equal ['ocaml'], advisory.packages.pluck('package_name')
    assert_equal 0, @osv.sync_advisories
  end

  test 'affected details backfill preserves cached packages and skips newer revisions' do
    entry = affected('crates.io', 'arrayfire', [{ introduced: '0.0.0-0' }, { fixed: '3.6.0' }])
    original = record('RUSTSEC-2018-0011', '2026-11-19T10:30:06.123456789Z', affected: [entry])
    newer = original.merge(id: 'RUSTSEC-newer')
    publish('crates.io', [original, newer])
    @source.sync_advisories
    row = @source.advisories.find_by!(uuid: original[:id])
    @source.advisories.where(uuid: newer[:id]).update_all(updated_at: row.updated_at + 1.second)
    cached = row.packages.sole.merge('affected_versions' => ['3.5.0'], 'statistics' => { 'downloads' => 125 })
    row.update_column(:packages, [cached])
    entry[:ecosystem_specific] = { affects: { os: ['windows'], arch: ['x86_64'], functions: [] } }
    publish('crates.io', [original, newer])
    checkpoint = @source.reload.metadata
    before = row.updated_at
    Sidekiq::Testing.fake! do
      assert_no_difference ['PackageSyncWorker.jobs.size', 'RelatedPackagesSyncWorker.jobs.size'] do
        assert_equal 1, @osv.backfill_affected_details
        assert_equal 0, @osv.backfill_affected_details
      end
    end
    package = row.reload.packages.sole
    assert_equal cached, package.except('osv_affected')
    assert_equal entry[:ecosystem_specific].as_json, package.dig('osv_affected', 0, 'ecosystem_specific')
    assert_equal before, row.updated_at
    assert_equal checkpoint, @source.reload.metadata
    assert_not @source.advisories.find_by!(uuid: newer[:id]).osv_affected_details?
  end

  test 'a later GIT sync replaces PyPA imports and clears removed details' do
    entry = affected('PyPI', 'orjson', [{ introduced: '2.0.10' }, { last_affected: '3.13.0' }])
    entry[:ranges] << { type: 'GIT', repo: 'https://github.com/ijl/orjson', events: [{ introduced: '0' }] }
    entry[:ecosystem_specific] = { imports: [{ attribute: 'loads', modules: ['orjson'] }] }
    advisory = record('PYSEC-2026-4403', '2026-12-14T22:30:03Z', affected: [entry])
    publish('PyPI', [advisory])
    publish('GIT', [advisory])
    Sidekiq::Testing.fake! do
      @source.sync_advisories
      row = @source.advisories.find_by!(uuid: advisory[:id])
      assert_equal 'loads', row.packages.sole.dig('osv_affected', 0, 'ecosystem_specific', 'imports', 0, 'attribute')
      entry.delete(:ecosystem_specific)
      changed = advisory.merge(modified: '2026-12-15T00:00:00Z')
      publish('GIT', [changed])
      stub_request(:get, "#{BASE}/GIT/#{advisory[:id]}.json").to_return(body: changed.to_json)
      @source.sync_advisories
      assert_not row.reload.osv_affected_details?
      assert row.affects_version?('pypi', 'orjson', '3.13.0')
    end
  end

  test 'Git range backfill fills only matching revisions without changing package data or sync state' do
    repo = 'https://github.com/ijl/orjson'
    events = [{ introduced: '728c464fa594dd868ac3449df601292fb1d7ca89' },
      { fixed: '506b3fa44aee9c6e2eb09255270a7d40a5fd5e45' }, { introduced: 'c369ea44820e2e0798f17f99a0dff65bec2186a9' }]
    release = affected('PyPI', 'orjson', [{ introduced: '3.8.4' }, { last_affected: '3.8.9' }])
    release[:ranges] << { type: 'GIT', repo: repo, events: events }
    record = record('PYSEC-2026-4406', '2026-12-14T22:30:03.312195049Z', affected: [release])
    newer = record.merge(id: 'GIT-newer')
    publish('GIT', [record, newer])
    Sidekiq::Testing.fake! do
      @source.sync_advisories
      row = @source.advisories.find_by!(uuid: record[:id])
      @source.advisories.where(uuid: newer[:id]).update_all(updated_at: row.updated_at + 1.second)
      @source.advisories.update_all(osv_git_ranges: nil)
      before = row.reload.attributes.except('osv_git_ranges')
      checkpoint = @source.reload.metadata
      assert_no_difference ['PackageSyncWorker.jobs.size', 'RelatedPackagesSyncWorker.jobs.size'] do
        assert_equal 1, @osv.backfill_git_ranges
        assert_equal 0, @osv.backfill_git_ranges
      end
      assert_equal before, row.reload.attributes.except('osv_git_ranges')
      assert_equal events.as_json, row.osv_git_ranges.sole['events']
      assert_nil @source.advisories.find_by!(uuid: newer[:id]).osv_git_ranges
      assert_equal checkpoint, @source.reload.metadata
    end
  end

  test 'updated and removed Git ranges stop matching their old repositories' do
    first = 'https://git.example.org/Project/server.git'
    second = 'https://github.com/example/second'
    third = 'https://github.com/example/third'
    git = record('GIT-test', '2026-11-19T10:30:06Z', affected: [{ ranges: [
      { type: 'GIT', repo: first }, { type: 'GIT', repo: second }
    ] }])
    publish('GIT', [git])
    @osv.sync_advisories
    advisory = @source.advisories.find_by!(uuid: git[:id])
    assert_equal [advisory], Advisory.repository_url(first)
    assert_empty Advisory.repository_url(first.downcase)

    changed = git.merge(modified: '2026-11-20T00:00:00Z', affected: [{ ranges: [{ type: 'GIT', repo: third, events: [{ introduced: '0' }] }] }])
    publish('GIT', [changed])
    stub_request(:get, "#{BASE}/GIT/#{git[:id]}.json").to_return(body: changed.to_json)
    @osv.sync_advisories
    assert_empty Advisory.repository_url(first)
    assert_empty Advisory.repository_url(second)
    assert_equal [advisory], Advisory.repository_url(third)
    assert_equal third, advisory.reload.osv_git_ranges.sole['repo']

    remaining = changed.merge(id: 'GIT-other', modified: '2026-11-21T00:00:00Z', affected: [{ ranges: [{ type: 'GIT', repo: second }] }])
    publish('GIT', [remaining])
    stub_request(:get, "#{BASE}/GIT/#{remaining[:id]}.json").to_return(body: remaining.to_json)
    canonical = stub_request(:get, "https://api.osv.dev/v1/vulns/#{git[:id]}")
    canonical.to_return(body: changed.to_json)
    @osv.sync_advisories
    assert_equal [advisory], Advisory.repository_url(third)

    publish('GIT', [remaining, changed])
    @osv.sync_advisories
    assert_equal [advisory], Advisory.repository_url(third)
    assert_requested canonical, times: 1

    publish('GIT', [remaining])
    canonical.to_return(status: 404)
    @osv.sync_advisories
    assert_equal [advisory], Advisory.repository_url(third)

    link = create(:related_package, advisory: advisory)
    removal = changed.merge(modified: '2026-11-22T00:00:00Z', affected: [])
    canonical.to_return(body: removal.to_json)
    @osv.sync_advisories
    assert_empty Advisory.repository_url(third)
    assert_predicate advisory.reload, :withdrawn?
    assert_nil advisory.osv_git_ranges
    refute RelatedPackage.exists?(link.id)
    assert_equal Time.iso8601(removal[:modified]), advisory.updated_at

    restored = changed.merge(modified: '2026-11-23T00:00:00Z')
    publish('GIT', [restored, remaining])
    stub_request(:get, "#{BASE}/GIT/#{git[:id]}.json").to_return(body: restored.to_json)
    @osv.sync_advisories
    assert_equal [advisory], Advisory.repository_url(third)
    assert_not advisory.reload.withdrawn?
  end

  test 'an unchanged package index retries missing IDs until OSV confirms withdrawal' do
    entry = record('JLSEC-2026-1885', '2026-12-02T14:45:10Z', affected: [
      affected('Julia', 'Example', [{ introduced: '0' }])
    ])
    other = entry.merge(id: 'JLSEC-other', modified: '2026-12-12T00:00:00Z')
    publish('Julia', [entry, other])
    @source.sync_advisories
    advisory = @source.advisories.find_by!(uuid: entry[:id])
    checkpoint = @source.reload.metadata
    publish('Julia', [other])
    withdrawn = { id: entry[:id], modified: '2026-12-11T19:15:02.287105302Z', withdrawn: '2026-12-05T21:12:00Z' }
    canonical = stub_request(:get, "https://api.osv.dev/v1/vulns/#{entry[:id]}").to_return(
      { status: 404 },
      { body: withdrawn.except(:withdrawn).merge(affected: []).to_json },
      { body: withdrawn.merge(id: other[:id]).to_json },
      { body: withdrawn.merge(withdrawn: 'invalid').to_json },
      { body: withdrawn.merge(modified: '2026-11-30T00:00:00Z').to_json },
      { body: withdrawn.to_json }
    )

    5.times do
      assert_equal 0, @source.sync_advisories
      assert_nil advisory.reload.withdrawn_at
    end
    assert_equal 1, @source.sync_advisories
    assert_equal Time.iso8601(withdrawn[:withdrawn]), advisory.reload.withdrawn_at
    assert_equal Time.iso8601(withdrawn[:modified]).floor(6), advisory.updated_at
    assert_equal 0, @source.sync_advisories
    assert_requested canonical, times: 6
    assert_equal checkpoint, @source.reload.metadata
    assert_requested :get, "#{BASE}/Julia/all.zip", times: 1
  end

  test 'an empty or truncated package index cannot trigger withdrawals or advance the checkpoint' do
    entries = 3.times.map { |i| @debian.merge(id: "DEBIAN-#{i}") }
    publish('Debian', entries)
    @osv.sync_advisories
    checkpoint = @source.reload.metadata
    publish('Debian', [])
    @osv.sync_advisories
    publish('Debian', [entries.first.merge(modified: '2026-12-10T00:00:00Z')])
    @osv.sync_advisories

    assert_equal 3, @source.advisories.not_withdrawn.ecosystem('debian').count
    assert_equal checkpoint, @source.reload.metadata
    assert_not_requested :get, %r{https://api\.osv\.dev/}
  end

  test 'a large gap in the Git index leaves linked advisories intact' do
    records = 3.times.map do |i|
      record("GIT-#{i}", '2026-11-19T10:30:06Z', affected: [{ ranges: [{ type: 'GIT', repo: "https://gitlab.com/group/repo#{i}" }] }])
    end
    publish('GIT', records)
    @osv.sync_advisories
    watermark = @source.reload.metadata.dig('osv_synced', 'GIT')
    latest = records.first.merge(modified: '2026-11-21T10:30:06Z')
    publish('GIT', [latest])
    stub_request(:get, "#{BASE}/GIT/#{latest[:id]}.json").to_return(body: latest.to_json)
    @osv.sync_advisories
    assert_equal watermark, @source.reload.metadata.dig('osv_synced', 'GIT')
    omitted = records.last.merge(modified: '2026-11-20T10:30:06Z', summary: 'Revised while absent')
    publish('GIT', [latest, records.second, omitted])
    stub_request(:get, "#{BASE}/GIT/#{omitted[:id]}.json").to_return(body: omitted.to_json)
    @osv.sync_advisories

    assert_equal omitted[:summary], @source.advisories.find_by!(uuid: omitted[:id]).title
    assert_equal 3, @source.advisories.not_withdrawn.where.not(affected_repository_urls: nil).count
    assert_not_requested :get, %r{https://api\.osv\.dev/}
  end

  test 'an unconfirmed missing Git record retries without replaying newer records' do
    git = record('GIT-missing', '2026-11-19T00:00:00Z', affected: [{ ranges: [{ type: 'GIT', repo: 'https://github.com/example/project' }] }])
    publish('GIT', [git])
    @osv.sync_advisories
    unavailable = stub_request(:get, "https://api.osv.dev/v1/vulns/#{git[:id]}").to_return(status: 404)
    newer = git.merge(id: 'GIT-newer', modified: '2026-11-21T00:00:00Z')
    publish('GIT', [newer])
    download = stub_request(:get, "#{BASE}/GIT/#{newer[:id]}.json").to_return(body: newer.to_json)
    @osv.sync_advisories
    @osv.sync_advisories
    assert_equal Time.iso8601(newer[:modified]), Time.iso8601(@source.reload.metadata.dig('osv_synced', 'GIT'))
    assert_requested unavailable, times: 2
    assert_requested download, times: 1

    restored = git.merge(modified: '2026-11-20T00:00:00Z', summary: 'Updated while absent')
    publish('GIT', [newer, restored])
    stub_request(:get, "#{BASE}/GIT/#{git[:id]}.json").to_return(body: restored.to_json)
    @osv.sync_advisories
    assert_equal restored[:summary], @source.advisories.find_by!(uuid: git[:id]).title
    assert_requested download, times: 1
    assert_requested :get, "#{BASE}/GIT/all.zip", times: 1
  end

  test 'an OSV mirror of an EEF record keeps the native advisory addressable' do
    native = create(:advisory, uuid: 'EEF-CVE-2025-0001')
    mirror = record(native.uuid, '2026-11-19T10:30:06Z', affected: [
      { ranges: [{ type: 'GIT', repo: 'https://github.com/erlang/otp' }] }
    ])
    publish('GIT', [mirror])
    @osv.sync_advisories
    assert_equal native, Advisory.find_by!(uuid: native.uuid)
    assert_includes Advisory.repository_url('https://github.com/erlang/otp').sole.identifiers, native.uuid
    assert_equal 1, Advisory.where(uuid: native.uuid).count
  end

  test 'a record that is withdrawn or stops naming a tracked release is marked withdrawn' do
    @osv.sync_advisories
    withdrawn = @debian.merge(modified: '2026-11-23T15:00:00Z', withdrawn: '2026-11-22T00:00:00Z', affected: [])
    moved = @ubuntu.merge(modified: '2026-11-23T16:00:00Z', affected: [affected('Ubuntu:22.04:LTS', 'rust-tar', [{ introduced: '0' }])])
    publish('Debian', [withdrawn, @old_release])
    publish('Ubuntu', [moved])
    stub_request(:get, "#{BASE}/Debian/DEBIAN-CVE-2023-26964.json").to_return(body: withdrawn.to_json)
    stub_request(:get, "#{BASE}/Ubuntu/UBUNTU-CVE-2026-33055.json").to_return(body: moved.to_json)

    @osv.sync_advisories

    assert_equal [Time.utc(2026, 11, 22), Time.utc(2026, 11, 23, 16)], @source.advisories.order(:uuid).pluck(:withdrawn_at)
    assert_empty Advisory.not_withdrawn.where(source: @source)
  end

  test 'a failure part way through keeps the follow-up work for the records already saved' do
    @osv.sync_advisories
    github = create(:advisory, uuid: 'GSA_new', identifiers: %w[GHSA-2222-3333-4444 CVE-2026-0001])
    first = record('DEBIAN-CVE-2026-0001', '2026-11-23T15:00:00Z', upstream: ['CVE-2026-0001'], affected: [affected('Debian:13', 'zlib', [{ introduced: '0' }])])
    second = record('DEBIAN-CVE-2026-0002', '2026-11-23T16:00:00Z', affected: [affected('Debian:13', 'curl', [{ introduced: '0' }])])
    publish('Debian', [first, second, @debian, @old_release])
    stub_request(:get, "#{BASE}/Debian/DEBIAN-CVE-2023-26964.json").to_return(body: @debian.to_json)
    stub_request(:get, "#{BASE}/Debian/DEBIAN-CVE-2026-0001.json").to_return(body: first.to_json)
    stub_request(:get, "#{BASE}/Debian/DEBIAN-CVE-2026-0002.json").to_return(status: 503)
    watermark = @source.reload.metadata.dig('osv_synced', 'Debian')

    Sidekiq::Testing.fake! do
      PackageSyncWorker.jobs.clear
      Sources::Osv.new(@source, http: PatchIndex::Http.new(interval: 0), batch_size: 1).sync_advisories
      assert_includes PackageSyncWorker.jobs.map { |job| job['args'] }, %w[debian zlib]
      PackageSyncWorker.jobs.clear
    end

    assert @source.advisories.exists?(uuid: 'DEBIAN-CVE-2026-0001')
    assert_equal ['DEBIAN-CVE-2026-0001'], github.reload.cached_related_advisories.pluck('uuid')
    assert_equal watermark, @source.reload.metadata.dig('osv_synced', 'Debian')
  end

  test 'a batch whose jobs could not be queued is written again on the next run' do
    github = create(:advisory, uuid: 'GSA_h2', identifiers: %w[GHSA-f8vr-r385-rh5r CVE-2023-26964])
    PackageSyncWorker.stubs(:perform_bulk).raises(RedisClient::CannotConnectError)
    assert_raises(RedisClient::CannotConnectError) { @osv.sync_advisories }
    PackageSyncWorker.unstub(:perform_bulk)

    advisory = @source.advisories.find_by!(uuid: 'DEBIAN-CVE-2023-26964')
    assert_equal Time.at(0), advisory.updated_at
    assert_equal [advisory.uuid], github.reload.cached_related_advisories.pluck('uuid')
    assert_nil @source.reload.metadata['osv_synced']

    Sidekiq::Testing.fake! do
      PackageSyncWorker.jobs.clear
      assert_equal 2, @osv.sync_advisories
      assert_equal [%w[debian rust-h2], %w[ubuntu rust-tar]], PackageSyncWorker.jobs.map { |job| job['args'] }.sort
      PackageSyncWorker.jobs.clear
    end
    assert_equal Time.iso8601(@debian[:modified]).floor(6), advisory.reload.updated_at
  end

  test 'a failed download leaves the export to be retried' do
    stub_request(:get, "#{BASE}/Debian/all.zip").to_return(status: 503)

    assert_equal 1, @osv.sync_advisories
    assert_equal ['Ubuntu'], @source.reload.metadata['osv_synced'].keys
  end
end
