require "test_helper"

class PackageTest < ActiveSupport::TestCase
  test "normalizes new identities only for case-insensitive ecosystems" do
    %w[npm nuget pypi packagist].each do |ecosystem|
      package = create(:package, ecosystem: ecosystem.upcase, name: 'Widget')
      assert_equal ecosystem, package.ecosystem
      assert_equal 'widget', package.name
      assert_equal package, Package.find_by_identity(ecosystem, 'WIDGET')
    end
    package = create(:package, ecosystem: 'maven', name: 'org.example:Widget')
    assert_equal 'org.example:Widget', package.name
    assert_nil Package.find_by_identity('maven', 'org.example:widget')
  end

  def stub_pypi_package(requested, name)
    create(:registry, name: 'pypi.org', ecosystem: 'pypi', purl_type: 'pypi') unless Registry.exists?(name: 'pypi.org')
    url = "https://packages.ecosyste.ms/api/v1/registries/pypi.org/packages/#{requested}"
    headers = { 'Content-Type' => 'application/json' }
    stub_request(:get, url).to_return(body: { name: name, dependent_repos_count: 7 }.to_json, headers: headers)
    stub_request(:get, "#{url}/version_numbers").to_return(body: ['1.0.0'].to_json, headers: headers)
  end

  test "sync stores the registry's PyPI name unless another row already has that identity" do
    package = create(:package, ecosystem: 'pypi', name: 'Zope_Interface')
    assert_equal 'zope_interface', package.name
    stub_pypi_package('zope_interface', 'zope.interface')
    package.sync
    assert_equal ['zope.interface', 7], package.reload.values_at(:name, :dependent_repos_count)
    assert_equal package, Package.find_by_identity('pypi', 'zope-interface')

    Package.insert_all!([{ ecosystem: 'pypi', name: 'zope-interface', created_at: Time.current, updated_at: Time.current }])
    stub_pypi_package('zope.interface', 'Zope-Interface')
    package.update_columns(dependent_repos_count: 0, last_synced_at: nil)
    package.sync
    assert_equal ['zope.interface', 7], package.reload.values_at(:name, :dependent_repos_count)
  end

  test "merging PyPI duplicates keeps the synced row and its links" do
    older = create(:package, ecosystem: 'pypi', name: 'jupyter_server')
    Package.insert_all!([{ ecosystem: 'pypi', name: 'jupyter-server', last_synced_at: Time.current, created_at: Time.current, updated_at: Time.current }])
    synced = Package.find_by!(name: 'jupyter-server')
    other = create(:package, ecosystem: 'pypi', name: 'requests')
    shared, moved = create(:advisory), create(:advisory)
    [[shared, older], [shared, synced], [moved, older], [moved, other]].each do |advisory, package|
      create(:related_package, advisory: advisory, package: package)
    end
    RelatedPackage.find_by!(advisory: shared, package: older).update_columns(match_kind: 'cpe')
    direct = create(:advisory, packages: [{ ecosystem: 'pypi', package_name: 'jupyter_server',
      versions: [{ vulnerable_version_range: '< 2' }] }])
    stub_pypi_package('jupyter-server', 'jupyter-server')

    merged = []
    assert_equal 1, Package.merge_pypi_duplicates { |keeper, others| merged << [keeper.name, others.map(&:name)] }
    assert_equal [['jupyter-server', ['jupyter_server']]], merged
    assert_equal %w[jupyter-server requests], Package.where(ecosystem: 'pypi').order(:name).pluck(:name)
    assert_equal [moved.id, shared.id].sort, RelatedPackage.where(package_id: synced.id).pluck(:advisory_id).sort
    assert_equal 1, RelatedPackage.where(package_id: other.id).count
    assert_equal 'cpe', RelatedPackage.find_by!(advisory: shared, package: synced).match_kind
    assert_equal ['1.0.0'], direct.reload.packages.first['affected_versions']
    assert_equal 0, Package.merge_pypi_duplicates
  end

  test "rejects new case variants of legacy names and permits metadata updates before cleanup" do
    package = create(:package, ecosystem: 'nuget', name: 'widget')
    package.update_columns(name: 'Widget')
    duplicate = build(:package, ecosystem: 'NuGet', name: 'WIDGET')
    refute duplicate.valid?
    assert_includes duplicate.errors[:name], 'has already been taken'

    legacy = create(:package, ecosystem: 'nuget', name: 'other-widget')
    legacy.update_columns(name: 'WIDGET')
    assert package.update(dependent_packages_count: 12)
    assert_equal 'Widget', package.reload.name
  end

  context "#packages_url" do
    setup do
      @registry = create(:registry, name: "github actions", ecosystem: "github-actions")
      @package = Package.create!(ecosystem: "github-actions", name: "buildalon/setup-steamcmd")
    end

    should "URL escape registry and package names with spaces" do
      expected_url = "https://packages.ecosyste.ms/registries/github+actions/packages/buildalon%2Fsetup-steamcmd"
      assert_equal expected_url, @package.packages_url
    end
  end

  context "#ping_url" do
    setup do
      @registry = create(:registry, name: "github actions", ecosystem: "github-actions")
      @package = Package.create!(ecosystem: "github-actions", name: "buildalon/setup-steamcmd")
    end

    should "URL escape registry and package names with spaces in ping URL" do
      expected_url = "https://packages.ecosyste.ms/api/v1/registries/github+actions/packages/buildalon%2Fsetup-steamcmd/ping"
      assert_equal expected_url, @package.ping_url
    end
  end

  context "#ping_for_resync" do
    setup do
      @registry = create(:registry, name: "npmjs.org")
      @package = Package.create!(ecosystem: "npm", name: "test-package")
    end

    should "send GET request to packages.ecosyste.ms ping endpoint" do
      stub_request(:get, "https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/test-package/ping")
        .to_return(status: 200, body: "", headers: {})

      @package.ping_for_resync

      assert_requested :get, "https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/test-package/ping"
    end

    should "handle network errors gracefully" do
      stub_request(:get, "https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/test-package/ping")
        .to_raise(StandardError.new("Network error"))

      # Should not raise an error
      assert_nothing_raised do
        @package.ping_for_resync
      end
    end

    should "URL escape registry and package names in ping request" do
      registry_with_spaces = create(:registry, name: "github actions", ecosystem: "github-actions")
      package_with_slash = Package.create!(ecosystem: "github-actions", name: "buildalon/setup-steamcmd")

      stub_request(:get, "https://packages.ecosyste.ms/api/v1/registries/github+actions/packages/buildalon%2Fsetup-steamcmd/ping")
        .to_return(status: 200, body: "", headers: {})

      package_with_slash.ping_for_resync

      assert_requested :get, "https://packages.ecosyste.ms/api/v1/registries/github+actions/packages/buildalon%2Fsetup-steamcmd/ping"
    end

    should "skip ping if registry is nil" do
      package_without_registry = Package.new(ecosystem: "unknown", name: "test")

      # Should not make any HTTP requests
      assert_not_requested :get, /.+/

      package_without_registry.ping_for_resync
    end
  end

  context "#sort_versions" do
    setup do
      @package = Package.new(ecosystem: "npm", name: "test-package")
    end

    should "sort versions in ascending order" do
      versions = ["1.0.0", "2.0.0", "1.1.0", "1.0.1"]
      expected = ["1.0.0", "1.0.1", "1.1.0", "2.0.0"]
      assert_equal expected, @package.sort_versions(versions)
    end

    should "handle versions with different number of parts" do
      versions = ["1.0", "1.0.0", "1.0.1", "1"]
      # In semantic versioning, "1" should be treated as "1.0.0.0", "1.0" as "1.0.0.0"
      # So the order should be: "1.0" (1.0.0.0), "1.0.0" (1.0.0.0), "1" (1.0.0.0), "1.0.1"
      # But since "1", "1.0", and "1.0.0" are equivalent, their relative order may vary
      # The important thing is that "1.0.1" comes last
      result = @package.sort_versions(versions)
      assert_equal "1.0.1", result.last
      assert result.include?("1")
      assert result.include?("1.0")
      assert result.include?("1.0.0")
    end

    should "handle versions with pre-release identifiers" do
      versions = ["1.0.0-alpha", "1.0.0", "1.0.0-beta", "1.0.0-alpha.1"]
      expected = ["1.0.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta"]
      assert_equal expected, @package.sort_versions(versions)
    end

    should "handle mixed numeric and string parts" do
      versions = ["1.0.0rc1", "1.0.0", "1.0.0rc2", "1.0.0a1"]
      expected = ["1.0.0", "1.0.0a1", "1.0.0rc1", "1.0.0rc2"]
      assert_equal expected, @package.sort_versions(versions)
    end

    should "handle empty array" do
      assert_equal [], @package.sort_versions([])
    end
  end

  context "#purl" do
    should "generate PURL for npm package" do
      package = build(:package, ecosystem: "npm", name: "lodash")
      assert_equal "pkg:npm/lodash", package.purl
    end

    should "generate PURL for rubygems package" do
      package = build(:package, ecosystem: "rubygems", name: "rails")
      assert_equal "pkg:gem/rails", package.purl
    end

    should "generate PURL for pypi package" do
      package = build(:package, ecosystem: "pypi", name: "django")
      assert_equal "pkg:pypi/django", package.purl
    end

    should "return nil for unsupported ecosystem" do
      package = build(:package, ecosystem: "unsupported", name: "package")
      assert_nil package.purl
    end
  end

  context "#repository_host" do
    should "return host from repository URL" do
      package = build(:package, repository_url: "https://github.com/rails/rails")
      assert_equal "github.com", package.repository_host
    end

    should "return nil when repository URL is blank" do
      package = build(:package, repository_url: nil)
      assert_nil package.repository_host
    end

    should "return nil for git SSH URLs" do
      package = build(:package, repository_url: "git@github.com:user/repo.git")
      assert_nil package.repository_host
    end

    should "return nil for git SSH URLs with different format" do
      package = build(:package, repository_url: "bcgit@git.bouncycastle.org:bc-fips-libs-2.1.X-java.git")
      assert_nil package.repository_host
    end

    should "return nil for invalid URLs" do
      package = build(:package, repository_url: "not a url")
      assert_nil package.repository_host
    end
  end

  context "#registry_name" do
    should "return registry name when available" do
      registry = create(:registry, name: "npmjs.org", ecosystem: "npm")
      package = build(:package, ecosystem: "npm", registry_url: "https://www.npmjs.com/package/lodash")
      assert_equal "npmjs.org", package.registry_name
    end

    should "return host from registry URL when registry name is not available" do
      package = build(:package, ecosystem: "unknown", registry_url: "https://example.com/package/test")
      assert_equal "example.com", package.registry_name
    end

    should "return nil when registry URL is blank" do
      package = build(:package, registry_url: nil)
      assert_nil package.registry_name
    end
  end

  test "releases without three parts appear in an advisory's cached version lists" do
    create(:package, ecosystem: 'pypi', name: 'widget', version_numbers: %w[2.1 0.9 1.0.0 2 1.0], last_synced_at: Time.current)
    advisory = create(:advisory, packages: [{ ecosystem: 'pypi', package_name: 'widget',
      versions: [{ vulnerable_version_range: '< 2' }] }])
    advisory.cache_affected_versions!
    package = advisory.reload.packages.first
    assert_equal %w[0.9 1.0 1.0.0], package['affected_versions'].sort
    assert_equal %w[2 2.1], package['unaffected_versions']
  end

  context "#affected_versions" do
    should "preserve original version strings for Go packages with v prefix" do
      registry = create(:registry, name: "go.dev", ecosystem: "go")
      package = Package.create!(
        ecosystem: "go",
        name: "golang.org/x/crypto",
        version_numbers: ["v1.0.0", "v1.1.0", "v1.2.0", "v2.0.0"]
      )

      # Test range that should match v1.x versions
      affected = package.affected_versions(">= 1.0.0, < 2.0.0")

      assert_equal ["v1.0.0", "v1.1.0", "v1.2.0"], affected
      assert affected.all? { |v| v.start_with?("v") }, "All Go versions should preserve v prefix"
    end

    should "work correctly for npm packages without v prefix" do
      registry = create(:registry, name: "npmjs.org", ecosystem: "npm")
      package = Package.create!(
        ecosystem: "npm",
        name: "test-package",
        version_numbers: ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
      )

      affected = package.affected_versions(">= 1.0.0, < 2.0.0")

      assert_equal ["1.0.0", "1.1.0", "1.2.0"], affected
    end

    should "handle mixed version formats and preserve v prefix" do
      registry = create(:registry, name: "go.dev", ecosystem: "go")
      package = Package.create!(
        ecosystem: "go",
        name: "github.com/test/package",
        version_numbers: ["v0.9.0", "v1.0.0", "v1.1.0", "v1.2.0"]
      )

      affected = package.affected_versions(">= 1.0.0")

      # Should include all versions >= 1.0.0 with original v prefix
      assert affected.include?("v1.0.0")
      assert affected.include?("v1.1.0")
      assert affected.include?("v1.2.0")
      assert_not affected.include?("v0.9.0")
      # Verify all returned versions preserve the v prefix
      assert affected.all? { |v| v.start_with?("v") }
    end

    should "return original invalid versions that match the range after normalization" do
      registry = create(:registry, name: "nuget.org", ecosystem: "nuget")
      package = Package.create!(
        ecosystem: "nuget",
        name: "Mammoth",
        version_numbers: ["1.6.0", "1.7.0-alpha.2", "1.7.0-alpha.3", "1.10.0", "1.11.0", "1.12.0"]
      )

      affected = package.affected_versions("< 1.11.0")

      # Should include the ORIGINAL alpha versions (not normalized)
      assert_includes affected, "1.7.0-alpha.2"
      assert_includes affected, "1.7.0-alpha.3"
      assert_includes affected, "1.6.0"
      assert_includes affected, "1.10.0"

      # Should not include versions >= 1.11.0
      refute_includes affected, "1.11.0"
      refute_includes affected, "1.12.0"
    end

    should "exclude completely invalid versions that don't look like semver" do
      registry = create(:registry, name: "npmjs.org", ecosystem: "npm")
      package = Package.create!(
        ecosystem: "npm",
        name: "test",
        version_numbers: ["1.0.0", "not-a-version", "1.7.0-alpha.2", "abcdef", "2.0.0"]
      )

      affected = package.affected_versions("< 3.0.0")

      # Should include valid and normalizable versions
      assert_includes affected, "1.0.0"
      assert_includes affected, "1.7.0-alpha.2"
      assert_includes affected, "2.0.0"

      # Should not include completely invalid versions
      refute_includes affected, "not-a-version"
      refute_includes affected, "abcdef"
    end

    should "not match versions outside rubygems prerelease range" do
      registry = create(:registry, name: "rubygems.org", ecosystem: "rubygems")
      package = Package.create!(
        ecosystem: "rubygems",
        name: "rack",
        version_numbers: ["2.2.22", "3.0.0.beta1", "3.0.0", "3.1.0", "3.1.20"]
      )

      affected = package.affected_versions(">= 3.0.0.beta1, < 3.1.20")

      assert_includes affected, "3.0.0.beta1"
      assert_includes affected, "3.0.0"
      assert_includes affected, "3.1.0"
      refute_includes affected, "2.2.22"
      refute_includes affected, "3.1.20"
    end

    should "handle multiple alpha versions that normalize to same version" do
      registry = create(:registry, name: "nuget.org", ecosystem: "nuget")
      package = Package.create!(
        ecosystem: "nuget",
        name: "test",
        version_numbers: ["1.7.0-alpha.2", "1.7.0-alpha.3", "2.0.0"]
      )

      affected = package.affected_versions("< 2.0.0")

      # Both should be returned as originals
      assert_equal 2, affected.count
      assert_includes affected, "1.7.0-alpha.2"
      assert_includes affected, "1.7.0-alpha.3"
    end
  end

  context "#fixed_versions" do
    should "preserve original version strings for Go packages with v prefix" do
      registry = create(:registry, name: "go.dev", ecosystem: "go")
      package = Package.create!(
        ecosystem: "go",
        name: "golang.org/x/crypto",
        version_numbers: ["v1.0.0", "v1.1.0", "v1.2.0", "v2.0.0"]
      )

      # Test range that should match v1.x versions (meaning v2.0.0 is fixed)
      fixed = package.fixed_versions(">= 1.0.0, < 2.0.0")

      assert_equal ["v2.0.0"], fixed
      assert fixed.all? { |v| v.start_with?("v") }, "All Go versions should preserve v prefix"
    end

    should "work correctly for npm packages without v prefix" do
      registry = create(:registry, name: "npmjs.org", ecosystem: "npm")
      package = Package.create!(
        ecosystem: "npm",
        name: "test-package",
        version_numbers: ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
      )

      fixed = package.fixed_versions(">= 1.0.0, < 2.0.0")

      assert_equal ["2.0.0"], fixed
    end

    should "exclude prerelease versions" do
      registry = create(:registry, name: "go.dev", ecosystem: "go")
      package = Package.create!(
        ecosystem: "go",
        name: "github.com/test/package",
        version_numbers: ["v1.0.0", "v1.1.0", "v2.0.0-beta", "v2.0.0"]
      )

      fixed = package.fixed_versions(">= 1.0.0, < 2.0.0")

      # Should exclude v2.0.0-beta (prerelease) but include v2.0.0
      assert_equal ["v2.0.0"], fixed
      assert_not fixed.include?("v2.0.0-beta")
    end
  end
end
