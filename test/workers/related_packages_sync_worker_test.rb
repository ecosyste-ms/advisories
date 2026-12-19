require "test_helper"

class RelatedPackagesSyncWorkerTest < ActiveSupport::TestCase
  context "#perform" do
    should "deduplicate case variants in bulk imports and reuse mixed-case legacy rows" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, references: ['https://github.com/example/project/issues/1'])
        legacy = create(:package, ecosystem: 'nuget', name: 'widget.core')
        legacy.update_columns(name: 'Widget.Core')
        response = [
          { ecosystem: 'NuGet', name: 'Widget.Core' },
          { ecosystem: 'nuget', name: 'widget.core' },
          { ecosystem: 'npm', name: 'NewWidget' },
          { ecosystem: 'npm', name: 'newwidget' }
        ]
        stub_request(:get, 'https://packages.ecosyste.ms/api/v1/packages/lookup')
          .with(query: { repository_url: advisory.repository_url, sort: 'created_at', order: 'asc', compact: 'true', page: '1' })
          .to_return(status: 200, body: response.to_json, headers: { 'Content-Type' => 'application/json' })

        assert_difference 'Package.count', 1 do
          RelatedPackagesSyncWorker.new.perform(advisory.id)
        end
        assert_equal 2, advisory.related_packages.count
        assert_includes advisory.related_package_records.pluck(:id), legacy.id
        assert_equal 'newwidget', advisory.related_package_records.find_by!(ecosystem: 'npm').name

        assert_no_difference ['Package.count', 'RelatedPackage.count'] do
          RelatedPackagesSyncWorker.new.perform(advisory.id)
          PackageSyncWorker.new.perform('nuget', 'WIDGET.CORE')
          PackageSyncWorker.new.perform('npm', 'NEWWIDGET')
        end
      end
    end

    should "only reconcile links after receiving the last package page" do
      Rails.stubs(:cache).returns(ActiveSupport::Cache::MemoryStore.new)
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, references: ['https://github.com/babel/babel'])
        second = create(:package, ecosystem: 'npm', name: '@babel/code-frame')
        link = create(:related_package, advisory: advisory, package: second, repo_package_count: 1)
        endpoint = 'https://packages.ecosyste.ms/api/v1/packages/lookup'
        query = { repository_url: advisory.repository_url, sort: 'created_at', order: 'asc', compact: 'true' }
        headers = { 'Content-Type' => 'application/json' }
        stub_request(:get, endpoint).with(query: query.merge(page: '1')).to_return(
          body: [{ name: '@babel/core', ecosystem: 'npm' }].to_json,
          headers: headers.merge('Link' => %(<#{endpoint}?#{query.merge(page: 2).to_query}>; rel="next")))
        stub_request(:get, endpoint).with(query: query.merge(page: '2')).to_return(
          { status: 503 },
          { body: [{ name: second.name, ecosystem: 'npm', repo_metadata: { fork: true } }].to_json, headers: headers })

        assert_raises(IOError) { RelatedPackagesSyncWorker.new.perform(advisory.id) }
        assert_equal 1, link.reload.repo_package_count
        assert_nil Package.find_by(name: '@babel/core')
        RelatedPackagesSyncWorker.new.perform(advisory.id)
        assert_equal 2, link.reload.repo_package_count
        assert link.repo_fork
        assert_equal "repo_fork", link.match_kind
        assert_equal %w[@babel/code-frame @babel/core], advisory.related_package_records.order(:name).pluck(:name)

        other = create(:advisory, references: advisory.references,
          packages: [{ "ecosystem" => "npm", "package_name" => "@babel/core", "versions" => [] }])
        travel 5.hours do
          RelatedPackagesSyncWorker.new.perform(other.id)
        end
        assert_equal [second.name], other.related_package_records.pluck(:name)
        assert other.related_packages.sole.repo_fork
        assert_requested :get, endpoint, query: query.merge(page: '1'), times: 2
        travel 6.hours + 1.minute do
          RelatedPackagesSyncWorker.new.perform(other.id)
        end
        assert_requested :get, endpoint, query: query.merge(page: '1'), times: 3
      end
    end

    should "call sync_related_packages on the advisory" do
      advisory = create(:advisory, repository_url: "https://github.com/owner/repo")
      advisory.expects(:sync_related_packages).once

      Advisory.stubs(:find_by).with(id: advisory.id).returns(advisory)

      RelatedPackagesSyncWorker.new.perform(advisory.id)
    end

    should "discard a lookup that finishes after the repository was removed" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory, references: ["https://github.com/google/brotli/issues/1"])
        link = create(:related_package, advisory: advisory)
        stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup}).to_return do
          advisory.update!(references: [])
          { body: [{ ecosystem: "conda", name: "brotli" }].to_json, headers: { "Content-Type" => "application/json" } }
        end

        RelatedPackagesSyncWorker.new.perform(advisory.id)

        refute RelatedPackage.exists?(link.id)
        assert_empty advisory.related_packages.reload
      end
    end

    should "handle missing advisory gracefully" do
      assert_nothing_raised do
        RelatedPackagesSyncWorker.new.perform(-1)
      end
    end

    should "sync duplicate lookup results and update existing relationships on retry" do
      Sidekiq::Testing.fake! do
        advisory = create(:advisory,
          references: ["https://github.com/psf/requests/issues/1"],
          packages: [{ "ecosystem" => "pypi", "package_name" => "requests", "versions" => [] }]
        )
        existing_package = create(:package, ecosystem: "conda", name: "requests")
        existing_related = create(:related_package,
          advisory: advisory, package: existing_package,
          name_match: false, match_kind: "unknown", repo_package_count: 1
        )
        stale_related = create(:related_package, advisory: advisory)
        response = [
          { "ecosystem" => "pypi", "name" => "requests" },
          { "ecosystem" => "conda", "name" => "requests" },
          { "ecosystem" => "conda", "name" => "requests" },
          { "ecosystem" => "Homebrew", "name" => "python-requests", "repo_metadata" => { "fork" => true } },
          { "ecosystem" => "homebrew", "name" => "python-requests", "repo_metadata" => { "fork" => true } }
        ]
        stub_request(:get, "https://packages.ecosyste.ms/api/v1/packages/lookup")
          .with(query: { repository_url: advisory.repository_url, sort: 'created_at', order: 'asc', compact: 'true', page: '1' })
          .to_return(status: 200, body: response.to_json, headers: { "Content-Type" => "application/json" })

        assert_difference "Package.count", 1 do
          RelatedPackagesSyncWorker.new.perform(advisory.id)
        end

        assert_equal [["conda", "requests"], ["homebrew", "python-requests"]],
          advisory.related_package_records.order(:ecosystem).pluck(:ecosystem, :name)
        assert existing_related.reload.name_match
        assert_equal "repackage", existing_related.match_kind
        assert_equal response.size, existing_related.repo_package_count
        refute RelatedPackage.exists?(stale_related.id)
        homebrew_related = advisory.related_packages.find_by!(package: Package.find_by!(ecosystem: "homebrew", name: "python-requests"))
        assert homebrew_related.repo_fork

        response.each { |package| package["repo_metadata"] = { "fork" => false } }
        stub_request(:get, "https://packages.ecosyste.ms/api/v1/packages/lookup")
          .with(query: { repository_url: advisory.repository_url, sort: 'created_at', order: 'asc', compact: 'true', page: '1' })
          .to_return(status: 200, body: response.to_json, headers: { "Content-Type" => "application/json" })

        assert_no_difference ["Package.count", "RelatedPackage.count"] do
          RelatedPackagesSyncWorker.new.perform(advisory.id)
        end
        refute homebrew_related.reload.repo_fork
      end
    end
  end
end
