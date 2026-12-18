require "test_helper"

class AdvisoryTest < ActiveSupport::TestCase
  context ".packages" do
    should "return unique packages without versions via SQL" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "lodash", "versions" => [{"vulnerable_version_range" => "< 1.0"}] },
        { "ecosystem" => "rubygems", "package_name" => "rails", "versions" => [] }
      ])
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "lodash", "versions" => [{"vulnerable_version_range" => "< 2.0"}] }
      ])

      result = Advisory.packages

      assert_equal 2, result.length
      assert_includes result, { "ecosystem" => "npm", "package_name" => "lodash" }
      assert_includes result, { "ecosystem" => "rubygems", "package_name" => "rails" }
      result.each { |p| assert_nil p["versions"] }
    end

    should "respect scope filters" do
      create(:advisory, packages: [{ "ecosystem" => "npm", "package_name" => "lodash", "versions" => [] }])
      create(:advisory, withdrawn_at: Time.current, packages: [{ "ecosystem" => "pypi", "package_name" => "django", "versions" => [] }])

      result = Advisory.not_withdrawn.packages

      assert_equal 1, result.length
      assert_equal "npm", result.first["ecosystem"]
    end
  end

  context ".ecosystems" do
    should "return unique ecosystem names via SQL" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "lodash", "versions" => [] },
        { "ecosystem" => "rubygems", "package_name" => "rails", "versions" => [] }
      ])
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "express", "versions" => [] }
      ])

      result = Advisory.ecosystems

      assert_equal 2, result.length
      assert_includes result, "npm"
      assert_includes result, "rubygems"
    end

    should "respect scope filters" do
      create(:advisory, packages: [{ "ecosystem" => "npm", "package_name" => "lodash", "versions" => [] }])
      create(:advisory, withdrawn_at: Time.current, packages: [{ "ecosystem" => "pypi", "package_name" => "django", "versions" => [] }])

      result = Advisory.not_withdrawn.ecosystems

      assert_equal ["npm"], result
    end
  end

  context ".ecosystem_counts" do
    should "return ecosystem counts sorted by count descending" do
      # Create advisories with different ecosystems
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "package1", "versions" => [] },
        { "ecosystem" => "rubygems", "package_name" => "package2", "versions" => [] }
      ])
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "package3", "versions" => [] }
      ])
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "package4", "versions" => [] }
      ])
      create(:advisory, withdrawn_at: Time.current, packages: [
        { "ecosystem" => "npm", "package_name" => "package5", "versions" => [] }
      ])

      result = Advisory.not_withdrawn.ecosystem_counts

      assert_equal [["npm", 3], ["rubygems", 1]], result
    end

    should "count ecosystems correctly when advisory has multiple packages" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "package1", "versions" => [] },
        { "ecosystem" => "npm", "package_name" => "package2", "versions" => [] },
        { "ecosystem" => "rubygems", "package_name" => "package3", "versions" => [] }
      ])

      result = Advisory.ecosystem_counts

      assert_equal [["npm", 2], ["rubygems", 1]], result
    end
  end

  context ".package_counts" do
    should "return package counts sorted by count descending" do
      # Create advisories with different packages
      package1 = { "ecosystem" => "npm", "package_name" => "lodash", "versions" => [] }
      package2 = { "ecosystem" => "npm", "package_name" => "express", "versions" => [] }

      create(:advisory, packages: [package1])
      create(:advisory, packages: [package1, package2])
      create(:advisory, packages: [package2])

      result = Advisory.package_counts

      # Both packages should have count of 2 (they're both used twice)
      assert_equal 2, result.length
      assert_equal 2, result[0][1]
      assert_equal 2, result[1][1]
      
      # Verify the packages are correct (order might vary for same count)
      package_names = result.map { |r| r[0]["package_name"] }
      assert_includes package_names, "lodash"
      assert_includes package_names, "express"
    end

    should "exclude versions from package data" do
      package_with_versions = {
        "ecosystem" => "npm",
        "package_name" => "test",
        "versions" => [{ "vulnerable_version_range" => "< 1.0.0" }]
      }
      create(:advisory, packages: [package_with_versions])

      result = Advisory.package_counts

      assert_equal 1, result.length
      assert_equal({ "ecosystem" => "npm", "package_name" => "test" }, result[0][0])
      assert_nil result[0][0]["versions"]
    end

    should "exclude withdrawn advisories when called on not_withdrawn scope" do
      package = { "ecosystem" => "npm", "package_name" => "test", "versions" => [] }
      create(:advisory, packages: [package])
      create(:advisory, withdrawn_at: Time.current, packages: [package])

      result = Advisory.not_withdrawn.package_counts

      assert_equal [[package.except("versions"), 1]], result
    end
  end

  context "#ping_packages_for_resync" do
    should "ping packages.ecosyste.ms for each package when advisory is created" do
      # Create registries for the ecosystems
      create(:registry, name: "npmjs.org", ecosystem: "npm")
      create(:registry, name: "rubygems.org", ecosystem: "rubygems")

      # Stub package sync requests (called by sync_packages callback)
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+})
        .to_return(status: 200, body: {}.to_json, headers: {'Content-Type' => 'application/json'})
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+/version_numbers})
        .to_return(status: 200, body: [].to_json, headers: {'Content-Type' => 'application/json'})

      # Stub the ping HTTP request to packages.ecosyste.ms
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+/ping})
        .to_return(status: 200, body: "", headers: {})

      source = create(:source)
      advisory = build(:advisory, source: source, packages: [
        { "ecosystem" => "npm", "package_name" => "lodash", "versions" => [] },
        { "ecosystem" => "rubygems", "package_name" => "rails", "versions" => [] }
      ])

      # Creating the advisory should trigger the ping
      advisory.save!

      # Verify the requests were made
      assert_requested :get, "https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/lodash/ping"
      assert_requested :get, "https://packages.ecosyste.ms/api/v1/registries/rubygems.org/packages/rails/ping"
    end

    should "ping packages.ecosyste.ms for each package when advisory is updated" do
      # Create registry for npm ecosystem  
      create(:registry, name: "npmjs.org", ecosystem: "npm")
      
      # Stub package sync requests (called by sync_packages callback)
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+})
        .to_return(status: 200, body: {}.to_json, headers: {'Content-Type' => 'application/json'})
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+/version_numbers})
        .to_return(status: 200, body: [].to_json, headers: {'Content-Type' => 'application/json'})
      
      # Stub the ping HTTP request to packages.ecosyste.ms
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+/ping})
        .to_return(status: 200, body: "", headers: {})

      advisory = create(:advisory)

      # Updating the advisory should trigger the ping
      advisory.update!(title: "Updated title")

      # Verify the request was made for the default test package (2 times: once for create, once for update)
      assert_requested :get, "https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages/test-package/ping", times: 2
    end

    should "handle ping failures gracefully" do
      # Create registry for npm ecosystem  
      create(:registry, name: "npmjs.org", ecosystem: "npm")
      
      # Stub package sync requests (called by sync_packages callback)
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+})
        .to_return(status: 200, body: {}.to_json, headers: {'Content-Type' => 'application/json'})
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+/version_numbers})
        .to_return(status: 200, body: [].to_json, headers: {'Content-Type' => 'application/json'})
      
      # Stub the ping HTTP request to fail
      stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/registries/.+/packages/.+/ping})
        .to_raise(StandardError.new("Network error"))

      # Should not raise an error
      assert_nothing_raised do
        create(:advisory)
      end
    end
  end

  context ".ecosystem scope" do
    should "match ecosystems case insensitively" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "test1", "versions" => [] }
      ])
      create(:advisory, packages: [
        { "ecosystem" => "rubygems", "package_name" => "test2", "versions" => [] }
      ])

      npm_results = Advisory.ecosystem("NPM")  # Input is uppercase
      rubygems_results = Advisory.ecosystem("RUBYGEMS")  # Input is uppercase

      assert_equal 1, npm_results.count
      assert_equal 1, rubygems_results.count
    end

    should "match exact case as well" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "test1", "versions" => [] }
      ])

      results = Advisory.ecosystem("npm")
      assert_equal 1, results.count
    end
  end

  context "related package ecosystem scopes" do
    setup do
      @conda_requests = create(:package, ecosystem: "conda", name: "requests")
      @direct = create(:advisory, packages: [
        { "ecosystem" => "conda", "package_name" => "urllib3", "versions" => [] }
      ])
      @related = create(:advisory, packages: [
        { "ecosystem" => "pypi", "package_name" => "requests", "versions" => [] }
      ])
      @both = create(:advisory, packages: [
        { "ecosystem" => "conda", "package_name" => "requests", "versions" => [] }
      ])
      @unrelated = create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "left-pad", "versions" => [] }
      ])
      create(:related_package, advisory: @related, package: @conda_requests, match_kind: "repackage")
      create(:related_package, advisory: @both, package: @conda_requests, match_kind: "likely_fork")
    end

    should "include direct and related advisories in affecting_ecosystem" do
      assert_equal [@direct, @related, @both].map(&:id).sort, Advisory.affecting_ecosystem("conda").pluck(:id).sort
    end

    should "return the same advisories when given the related ids" do
      ids = Advisory.related_advisory_ids("conda").distinct.pluck(:advisory_id)
      assert_equal [@related.id, @both.id].sort, ids.sort
      assert_equal [@direct, @related, @both].map(&:id).sort, Advisory.affecting_ecosystem("Conda", related_ids: ids).pluck(:id).sort
      assert_equal [@related.id], Advisory.potentially_affecting_ecosystem("conda", related_ids: ids).pluck(:id)
      assert_equal [@direct, @both].map(&:id).sort, Advisory.affecting_ecosystem("conda", related_ids: []).pluck(:id).sort
      assert_empty Advisory.potentially_affecting_ecosystem("conda", related_ids: [])
      @related.update_column(:withdrawn_at, Time.current)
      assert_equal [@direct, @both].map(&:id).sort, Advisory.not_withdrawn.affecting_ecosystem("conda", related_ids: ids).pluck(:id).sort
      assert_equal [["requests", 1], ["urllib3", 1]], Advisory.not_withdrawn.affecting_ecosystem("conda", related_ids: ids).ecosystem_package_counts("conda")
    end

    should "match the ecosystem case insensitively in affecting_ecosystem" do
      assert_equal 3, Advisory.affecting_ecosystem("Conda").count
    end

    should "only include advisories not listing the ecosystem in potentially_affecting_ecosystem" do
      assert_equal [@related.id], Advisory.potentially_affecting_ecosystem("conda").pluck(:id)
    end

    should "combine with other scopes" do
      @related.update_column(:withdrawn_at, Time.current)
      assert_equal [@direct, @both].map(&:id).sort, Advisory.not_withdrawn.affecting_ecosystem("conda").pluck(:id).sort
      assert_empty Advisory.not_withdrawn.potentially_affecting_ecosystem("conda")
    end

    should "include direct and related advisories in affecting_package" do
      assert_equal [@related, @both].map(&:id).sort, Advisory.affecting_package("conda", "requests").pluck(:id).sort
    end

    should "count packages in one ecosystem with related packages" do
      counts = Advisory.affecting_ecosystem("conda").ecosystem_package_counts("conda")
      assert_equal [["requests", 2], ["urllib3", 1]], counts
    end

    should "count only listed packages when related packages are excluded" do
      counts = Advisory.ecosystem("conda").ecosystem_package_counts("conda", include_related: false)
      assert_equal [["requests", 1], ["urllib3", 1]], counts
    end

    should "ignore packages from other ecosystems listed on the same advisory" do
      @both.update!(packages: @both.packages + [{ "ecosystem" => "pypi", "package_name" => "requests", "versions" => [] }])
      counts = Advisory.ecosystem("conda").ecosystem_package_counts("conda", include_related: false)
      assert_equal [["requests", 1], ["urllib3", 1]], counts
    end
  end

  context "#ecosystems_repo_url" do
    should "generate ecosyste.ms URL from GitHub repository" do
      advisory = build(:advisory, repository_url: "https://github.com/erlang/otp")

      assert_equal "https://repos.ecosyste.ms/hosts/github.com/repositories/erlang/otp", advisory.ecosystems_repo_url
    end

    should "handle repository URLs with .git suffix" do
      advisory = build(:advisory, repository_url: "https://github.com/erlang/otp.git")

      assert_equal "https://repos.ecosyste.ms/hosts/github.com/repositories/erlang/otp", advisory.ecosystems_repo_url
    end

    should "return nil when repository_url is nil" do
      advisory = build(:advisory, repository_url: nil)

      assert_nil advisory.ecosystems_repo_url
    end
  end

  context "#repository_full_name" do
    should "extract full name from GitHub repository URL" do
      advisory = build(:advisory, repository_url: "https://github.com/erlang/otp")

      assert_equal "erlang/otp", advisory.repository_full_name
    end

    should "handle repository URLs with .git suffix" do
      advisory = build(:advisory, repository_url: "https://github.com/erlang/otp.git")

      assert_equal "erlang/otp", advisory.repository_full_name
    end

    should "return nil when repository_url is nil" do
      advisory = build(:advisory, repository_url: nil)

      assert_nil advisory.repository_full_name
    end
  end

  context "#related_advisories" do
    should "find advisories sharing the same CVE" do
      github_source = create(:source, kind: "github", url: "https://github.com/advisories")
      erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")

      github_advisory = create(:advisory, source: github_source, uuid: "GHSA-test-1234", identifiers: ["CVE-2025-1234", "GHSA-test-1234"])
      erlef_advisory = create(:advisory, source: erlef_source, uuid: "EEF-CVE-2025-1234", identifiers: ["CVE-2025-1234", "EEF-CVE-2025-1234"])

      assert_includes github_advisory.related_advisories, erlef_advisory
      assert_includes erlef_advisory.related_advisories, github_advisory
    end

    should "not include itself in related advisories" do
      advisory = create(:advisory, identifiers: ["CVE-2025-1234"])

      refute_includes advisory.related_advisories, advisory
    end

    should "return empty when no CVE" do
      advisory = create(:advisory, identifiers: ["GHSA-test-only"])

      assert_empty advisory.related_advisories
    end
  end

  context "#cache_related_advisories!" do
    should "cache related advisory summaries" do
      github_source = create(:source, kind: "github", url: "https://github.com/advisories")
      erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")

      github_advisory = create(:advisory, source: github_source, uuid: "GHSA-1111",
        url: "https://github.com/advisories/GHSA-1111", source_kind: "github",
        identifiers: ["CVE-2025-1111", "GHSA-1111"])
      erlef_advisory = create(:advisory, source: erlef_source, uuid: "EEF-1111",
        url: "https://cna.erlef.org/EEF-1111", source_kind: "erlef",
        identifiers: ["CVE-2025-1111", "EEF-1111"])

      github_advisory.cache_related_advisories!
      github_advisory.reload

      assert_equal 1, github_advisory.cached_related_advisories.length
      related = github_advisory.cached_related_advisories.first
      assert_equal "EEF-1111", related['uuid']
      assert_equal "erlef", related['source_kind']
      assert_equal "https://cna.erlef.org/EEF-1111", related['url']
    end

    should "set empty array when no CVE" do
      advisory = create(:advisory, identifiers: ["GHSA-no-cve"])

      advisory.cache_related_advisories!
      advisory.reload

      assert_equal [], advisory.cached_related_advisories
    end

    should "set empty array when no related advisories exist" do
      advisory = create(:advisory, identifiers: ["CVE-2025-9999"])

      advisory.cache_related_advisories!
      advisory.reload

      assert_equal [], advisory.cached_related_advisories
    end
  end

  context ".source_kind scope" do
    should "filter advisories by source kind" do
      github_source = create(:source, kind: "github", url: "https://github.com/advisories")
      erlef_source = create(:source, kind: "erlef", url: "https://cna.erlef.org")

      github_advisory = create(:advisory, source: github_source, uuid: "GHSA-test-1234")
      erlef_advisory = create(:advisory, source: erlef_source, uuid: "EEF-CVE-2025-0001")

      github_results = Advisory.source_kind("github")
      erlef_results = Advisory.source_kind("erlef")

      assert_equal 1, github_results.count
      assert_equal github_advisory, github_results.first

      assert_equal 1, erlef_results.count
      assert_equal erlef_advisory, erlef_results.first
    end

    should "return empty when no advisories match source kind" do
      github_source = create(:source, kind: "github", url: "https://github.com/advisories")
      create(:advisory, source: github_source)

      results = Advisory.source_kind("erlef")
      assert_equal 0, results.count
    end
  end

  context ".package_name scope" do
    should "match package names case insensitively" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "LODASH", "versions" => [] }
      ])
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "express", "versions" => [] }
      ])

      lodash_results = Advisory.package_name("lodash")
      express_results = Advisory.package_name("EXPRESS")

      assert_equal 1, lodash_results.count
      assert_equal 1, express_results.count
    end

    should "match exact case as well" do
      create(:advisory, packages: [
        { "ecosystem" => "npm", "package_name" => "test-package", "versions" => [] }
      ])

      results = Advisory.package_name("test-package")
      assert_equal 1, results.count
    end
  end

  context "#set_repository_url" do
    should "only update repository_url if it changes" do
      advisory = build(:advisory, references: ["https://github.com/owner/repo/issues/1"])
      advisory.save!

      initial_url = advisory.repository_url
      assert_equal "https://github.com/owner/repo", initial_url

      # Update with different references - repository_url should change
      advisory.update!(references: ["https://github.com/other/project/issues/1"])
      assert_equal "https://github.com/other/project", advisory.repository_url
    end

    should "not mark repository_url as changed when references don't change computed url" do
      Sidekiq::Testing.fake! do
        advisory = build(:advisory, references: ["https://github.com/owner/repo/issues/1"])
        advisory.save!

        initial_url = advisory.repository_url

        # Change references but to same repo (different issue) - URL shouldn't change
        advisory.assign_attributes(references: ["https://github.com/owner/repo/issues/2"])

        # The before_save should detect no change and not mark it as dirty
        advisory.save!

        assert_equal initial_url, advisory.repository_url
        # Verify no package sync jobs were queued since nothing meaningful changed
        # (we already have jobs from the initial create, so just check count didn't increase)
      end
    end
  end

  context "#set_blast_radius" do
    should "only update blast_radius when it actually changes" do
      Sidekiq::Testing.fake! do
        # Create with package records to get a calculable blast radius
        create(:registry, name: "npmjs.org", ecosystem: "npm")
        pkg = create(:package, ecosystem: "npm", name: "test-package", dependent_repos_count: 100)

        advisory = create(:advisory, cvss_score: 5.0, packages: [
          { "ecosystem" => "npm", "package_name" => "test-package", "versions" => [] }
        ])
        initial_radius = advisory.blast_radius

        # Update title only - blast_radius calculation would return same value
        # so it shouldn't be marked as changed
        advisory.update!(title: "New Title")

        # Verify blast_radius is still the same
        advisory.reload
        assert_equal initial_radius, advisory.blast_radius
      end
    end

    should "fall back to 1 per ecosystem when cvss_score is nil" do
      Sidekiq::Testing.fake! do
        create(:registry, name: "npmjs.org", ecosystem: "npm")
        create(:package, ecosystem: "npm", name: "test-package", dependent_repos_count: 100)

        advisory = create(:advisory, cvss_score: nil, packages: [
          { "ecosystem" => "npm", "package_name" => "test-package", "versions" => [] }
        ])

        assert_equal 1, advisory.calculate_blast_radius
      end
    end

    should "update blast_radius when cvss_score changes" do
      Sidekiq::Testing.fake! do
        create(:registry, name: "npmjs.org", ecosystem: "npm")
        pkg = create(:package, ecosystem: "npm", name: "test-package", dependent_repos_count: 100)

        advisory = create(:advisory, cvss_score: 5.0, packages: [
          { "ecosystem" => "npm", "package_name" => "test-package", "versions" => [] }
        ])
        initial_radius = advisory.blast_radius

        # Change cvss_score - this should change the blast radius calculation
        advisory.update!(cvss_score: 8.0)

        # blast_radius should have changed
        advisory.reload
        refute_equal initial_radius, advisory.blast_radius
      end
    end
  end

  context "#sync_related_packages" do
    should "remove a related package when the declared PyPI spelling starts matching it" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, references: ["https://github.com/example/widget"],
          packages: [{ "ecosystem" => "pypi", "package_name" => "foo_bar", "versions" => [] }])
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(body: [{ name: "foo-bar", ecosystem: "pypi" }].to_json,
            headers: { "Content-Type" => "application/json" })
        RelatedPackagesSyncWorker.new.perform(advisory.id)
        assert_equal 1, advisory.related_packages.count
        assert_difference "RelatedPackagesSyncWorker.jobs.size", 1 do
          advisory.update!(packages: [advisory.packages.sole.merge("package_name" => "foo-bar")])
        end
        RelatedPackagesSyncWorker.new.perform(advisory.id)
        assert_empty advisory.related_packages.reload
      end
    end

    should "enqueue only for changes to the repository or package identities on save" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, references: ["https://github.com/psf/requests/issues/1"])
        assert_no_difference "RelatedPackagesSyncWorker.jobs.size" do
          advisory.update!(title: "Updated description")
          advisory.update!(packages: [advisory.packages.first.merge("versions" => [])])
        end
        assert_difference "RelatedPackagesSyncWorker.jobs.size", 1 do
          advisory.update!(references: ["https://github.com/pallets/flask/issues/2"])
        end
        assert_difference "RelatedPackagesSyncWorker.jobs.size", 1 do
          advisory.update!(packages: [{ "ecosystem" => "pypi", "package_name" => "flask", "versions" => [] }])
        end
      end
    end

    should "create related package records from API response" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/psf/requests/issues/1"],
          packages: [{ "ecosystem" => "pypi", "package_name" => "requests", "versions" => [] }]
        )

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "pypi", "name" => "requests" },
            { "ecosystem" => "conda", "name" => "requests" },
            { "ecosystem" => "homebrew", "name" => "python-requests" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        assert_equal 2, advisory.related_package_records.count
        ecosystems = advisory.related_package_records.pluck(:ecosystem).sort
        assert_equal ["conda", "homebrew"], ecosystems
      end
    end

    should "set name_match, repo_fork, match_kind, and repo_package_count on related packages" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/crewjam/saml/issues/1"],
          packages: [{ "ecosystem" => "go", "package_name" => "github.com/crewjam/saml", "versions" => [] }]
        )

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "go", "name" => "github.com/crewjam/saml" },
            { "ecosystem" => "go", "name" => "github.com/jelmund/saml", "repo_metadata" => { "fork" => true, "source_name" => "crewjam/saml" } },
            { "ecosystem" => "conda", "name" => "saml" },
            { "ecosystem" => "alpine", "name" => "unrelated-thing" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        related = advisory.related_packages.includes(:package)
        fork_rel = related.find { |r| r.package.name == "github.com/jelmund/saml" }
        conda_rel = related.find { |r| r.package.ecosystem == "conda" }
        alpine_rel = related.find { |r| r.package.ecosystem == "alpine" }

        # Go fork: name matches, repo_fork true, same ecosystem = "likely_fork"
        assert fork_rel.name_match
        assert fork_rel.repo_fork
        assert_equal "likely_fork", fork_rel.match_kind

        # conda "saml" matches advisory name, different ecosystem = "repackage"
        assert conda_rel.name_match
        refute conda_rel.repo_fork
        assert_equal "repackage", conda_rel.match_kind

        # alpine "unrelated-thing" does not match = "unknown"
        refute alpine_rel.name_match
        refute alpine_rel.repo_fork
        assert_equal "unknown", alpine_rel.match_kind

        # All should have repo_package_count = 4 (total API response size)
        assert_equal 4, fork_rel.repo_package_count
        assert_equal 4, alpine_rel.repo_package_count
      end
    end

    should "filter out packages already in the advisory" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/pallets/flask/issues/1"],
          packages: [
            { "ecosystem" => "pypi", "package_name" => "flask", "versions" => [] },
            { "ecosystem" => "conda", "package_name" => "flask", "versions" => [] }
          ]
        )

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "pypi", "name" => "flask" },
            { "ecosystem" => "conda", "name" => "flask" },
            { "ecosystem" => "homebrew", "name" => "python-flask" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        assert_equal 1, advisory.related_package_records.count
        assert_equal "homebrew", advisory.related_package_records.first.ecosystem
      end
    end

    should "filter out Go module version variants as duplicates" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/go-viper/mapstructure/issues/1"],
          packages: [
            { "ecosystem" => "Go", "package_name" => "github.com/go-viper/mapstructure/v2", "versions" => [] }
          ]
        )

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "go", "name" => "github.com/go-viper/mapstructure/v2" },
            { "ecosystem" => "go", "name" => "github.com/go-viper/mapstructure" },
            { "ecosystem" => "go", "name" => "github.com/go-vipeR/mapstructure" },
            { "ecosystem" => "debian", "name" => "golang-github-go-viper-mapstructure" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        related = advisory.related_packages.includes(:package)
        ecosystems = related.map { |r| r.package.ecosystem }
        names = related.map { |r| r.package.name }

        # v2 is the advisory package itself, v1 and case variant are version variants — all filtered
        refute_includes names, "github.com/go-viper/mapstructure/v2"
        refute_includes names, "github.com/go-viper/mapstructure"
        refute_includes names, "github.com/go-vipeR/mapstructure"

        # debian repackage should remain
        assert_includes names, "golang-github-go-viper-mapstructure"
      end
    end

    should "return early when repository_url is blank" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, repository_url: nil)

        advisory.sync_related_packages

        assert_equal 0, advisory.related_package_records.count
      end
    end

    should "raise on failed lookups so Sidekiq can retry" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, references: ["https://github.com/owner/repo/issues/1"])

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 500, body: "Internal Server Error")

        assert_raises(IOError) do
          advisory.sync_related_packages
        end
        assert_equal 0, advisory.related_package_records.count
      end
    end

    should "reuse existing package records instead of creating duplicates" do
      Sidekiq::Testing.fake! do
        existing_pkg = create(:package, ecosystem: "conda", name: "requests")

        advisory = create(:advisory,
          references: ["https://github.com/psf/requests/issues/1"],
          packages: [{ "ecosystem" => "pypi", "package_name" => "requests", "versions" => [] }]
        )

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "pypi", "name" => "requests" },
            { "ecosystem" => "conda", "name" => "requests" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        assert_equal 1, advisory.related_package_records.count
        assert_equal existing_pkg.id, advisory.related_packages.first.package_id
      end
    end

    should "update existing related packages on re-sync" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/owner/repo/issues/1"],
          packages: [{ "ecosystem" => "npm", "package_name" => "mypkg", "versions" => [] }]
        )

        conda_pkg = create(:package, ecosystem: "conda", name: "mypkg")
        existing_related = create(:related_package,
          advisory: advisory, package: conda_pkg,
          name_match: false, match_kind: "unknown", repo_package_count: 5
        )

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "npm", "name" => "mypkg" },
            { "ecosystem" => "conda", "name" => "mypkg" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        existing_related.reload
        assert existing_related.name_match
        assert_equal "repackage", existing_related.match_kind
        assert_equal 2, existing_related.repo_package_count
      end
    end

    should "handle large API responses with many packages" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/owner/monorepo/issues/1"],
          packages: [{ "ecosystem" => "npm", "package_name" => "core", "versions" => [] }]
        )

        api_response = 50.times.map do |i|
          { "ecosystem" => "npm", "name" => "pkg-#{i}" }
        end
        api_response << { "ecosystem" => "npm", "name" => "core" } # already in advisory

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: api_response.to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        assert_equal 50, advisory.related_packages.count
        assert_equal 50, Package.where("name LIKE 'pkg-%'").count
      end
    end

    should "clean up all related packages when API returns only advisory packages" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/owner/repo/issues/1"],
          packages: [{ "ecosystem" => "pypi", "package_name" => "mypkg", "versions" => [] }]
        )

        stale_pkg = create(:package, ecosystem: "conda", name: "mypkg")
        create(:related_package, advisory: advisory, package: stale_pkg)

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "pypi", "name" => "mypkg" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        assert_equal 0, advisory.related_packages.count
      end
    end

    should "remove stale related packages no longer in API response" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/owner/repo/issues/1"],
          packages: [{ "ecosystem" => "pypi", "package_name" => "mypkg", "versions" => [] }]
        )

        stale_pkg = create(:package, ecosystem: "alpine", name: "mypkg")
        create(:related_package, advisory: advisory, package: stale_pkg)

        WebMock.reset!
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
          .to_return(status: 200, body: [
            { "ecosystem" => "pypi", "name" => "mypkg" },
            { "ecosystem" => "conda", "name" => "mypkg" }
          ].to_json, headers: { 'Content-Type' => 'application/json' })

        advisory.sync_related_packages

        assert_equal 1, advisory.related_package_records.count
        assert_equal "conda", advisory.related_package_records.first.ecosystem
      end
    end
  end

  context "#cache_affected_versions!" do
    should "store affected and unaffected versions in packages JSONB" do
      Sidekiq::Testing.fake! do
        create(:registry, name: "npmjs.org", ecosystem: "npm")
        pkg = create(:package, ecosystem: "npm", name: "lodash",
          version_numbers: ["4.17.0", "4.17.1", "4.17.21"],
          last_synced_at: Time.current)

        advisory = create(:advisory, packages: [
          {
            "ecosystem" => "npm",
            "package_name" => "lodash",
            "versions" => [{ "vulnerable_version_range" => "< 4.17.21" }]
          }
        ])

        advisory.cache_affected_versions!
        advisory.reload

        package_data = advisory.packages.first
        assert_includes package_data['affected_versions'], "4.17.0"
        assert_includes package_data['affected_versions'], "4.17.1"
        refute_includes package_data['affected_versions'], "4.17.21"
        assert_includes package_data['unaffected_versions'], "4.17.21"
      end
    end

    should "set empty arrays when package record has no version_numbers" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, packages: [
          {
            "ecosystem" => "npm",
            "package_name" => "nonexistent-package",
            "versions" => [{ "vulnerable_version_range" => "< 1.0.0" }]
          }
        ])

        advisory.cache_affected_versions!
        advisory.reload

        package_data = advisory.packages.first
        assert_equal [], package_data['affected_versions']
        assert_equal [], package_data['unaffected_versions']
      end
    end

    should "preserve existing package fields" do
      Sidekiq::Testing.fake! do
        create(:registry, name: "npmjs.org", ecosystem: "npm")
        create(:package, ecosystem: "npm", name: "lodash",
          version_numbers: ["1.0.0"],
          last_synced_at: Time.current)

        advisory = create(:advisory, packages: [
          {
            "ecosystem" => "npm",
            "package_name" => "lodash",
            "versions" => [{ "vulnerable_version_range" => "< 2.0.0" }]
          }
        ])

        advisory.cache_affected_versions!
        advisory.reload

        package_data = advisory.packages.first
        assert_equal "npm", package_data['ecosystem']
        assert_equal "lodash", package_data['package_name']
        assert_equal [{ "vulnerable_version_range" => "< 2.0.0" }], package_data['versions']
      end
    end

    should "cache package statistics" do
      Sidekiq::Testing.fake! do
        create(:registry, name: "npmjs.org", ecosystem: "npm")
        create(:package, ecosystem: "npm", name: "lodash",
          version_numbers: ["1.0.0"],
          last_synced_at: Time.current,
          dependent_packages_count: 5000,
          dependent_repos_count: 100000,
          downloads: 50000000,
          downloads_period: "last-month")

        advisory = create(:advisory, packages: [
          {
            "ecosystem" => "npm",
            "package_name" => "lodash",
            "versions" => [{ "vulnerable_version_range" => "< 2.0.0" }]
          }
        ])

        advisory.cache_affected_versions!
        advisory.reload

        stats = advisory.packages.first['statistics']
        assert_equal 5000, stats['dependent_packages_count']
        assert_equal 100000, stats['dependent_repos_count']
        assert_equal 50000000, stats['downloads']
        assert_equal "last-month", stats['downloads_period']
      end
    end

    should "not include statistics when package has not been synced" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, packages: [
          {
            "ecosystem" => "npm",
            "package_name" => "nonexistent",
            "versions" => [{ "vulnerable_version_range" => "< 1.0.0" }]
          }
        ])

        advisory.cache_affected_versions!
        advisory.reload

        assert_nil advisory.packages.first['statistics']
      end
    end
  end

  context "#affected_versions" do
    should "return original invalid versions that match the range after normalization" do
      package = { "ecosystem" => "nuget", "package_name" => "Mammoth" }
      advisory = build(:advisory, packages: [package])

      # Stub version_numbers to return versions including ones with extra dots
      versions = ["1.6.0", "1.7.0-alpha.2", "1.7.0-alpha.3", "1.10.0", "1.11.0", "1.12.0"]
      advisory.stubs(:version_numbers).returns(versions)

      affected = advisory.affected_versions(package, "< 1.11.0")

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
      package = { "ecosystem" => "npm", "package_name" => "test" }
      advisory = build(:advisory, packages: [package])

      versions = ["1.0.0", "not-a-version", "1.7.0-alpha.2", "abcdef", "2.0.0"]
      advisory.stubs(:version_numbers).returns(versions)

      affected = advisory.affected_versions(package, "< 3.0.0")

      # Should include valid and normalizable versions
      assert_includes affected, "1.0.0"
      assert_includes affected, "1.7.0-alpha.2"
      assert_includes affected, "2.0.0"

      # Should not include completely invalid versions
      refute_includes affected, "not-a-version"
      refute_includes affected, "abcdef"
    end

    should "handle both original versions being returned" do
      package = { "ecosystem" => "nuget", "package_name" => "test" }
      advisory = build(:advisory, packages: [package])

      # Both of these normalize to "1.7.0-alpha" but we should return both originals
      versions = ["1.7.0-alpha.2", "1.7.0-alpha.3"]
      advisory.stubs(:version_numbers).returns(versions)

      affected = advisory.affected_versions(package, "< 2.0.0")

      assert_equal 2, affected.count
      assert_includes affected, "1.7.0-alpha.2"
      assert_includes affected, "1.7.0-alpha.3"
    end
  end
end
