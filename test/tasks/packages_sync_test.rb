require 'test_helper'
require 'rake'

class PackagesSyncTest < ActiveSupport::TestCase
  test "daily sync queues each package identity and repository once across batches" do
    load Rails.root.join('lib/tasks/packages.rake') unless Rake::Task.task_defined?('packages:sync_packages')
    source = create(:source)
    pypi = { ecosystem: 'pypi', package_name: 'Zope_Interface' }
    go = { ecosystem: 'go', package_name: 'github.com/Owner/Widget' }
    Sidekiq::Testing.fake! do
      first = create(:advisory, source: source, references: ['https://github.com/example/first'], packages: [pypi, go])
      Advisory.insert_all!(1000.times.map { |i| { uuid: "sync-#{i}", source_id: source.id, packages: [pypi] } })
      last = create(:advisory, source: source, references: ['https://github.com/example/last'],
        packages: [pypi.merge(package_name: 'zope.interface'), go.merge(package_name: 'github.com/owner/widget')])
      create(:advisory, source: source, references: first.references, packages: [go])
      create(:advisory, source: source, references: ['https://github.com/example/empty'], packages: [])

      PackageSyncWorker.jobs.clear
      RelatedPackagesSyncWorker.jobs.clear
      RepositoryPackagesSyncWorker.jobs.clear
      Rake::Task['packages:sync_packages'].execute

      jobs = PackageSyncWorker.jobs.map { |job| Package.identity_key(*job['args']) }
      assert_equal [%w[go github.com/Owner/Widget], %w[go github.com/owner/widget], %w[pypi zope-interface]], jobs.sort
      assert_empty RelatedPackagesSyncWorker.jobs
      assert_equal [first.repository_url, last.repository_url], RepositoryPackagesSyncWorker.jobs.map { |job| job['args'].first }.sort
    ensure
      PackageSyncWorker.jobs.clear
      RelatedPackagesSyncWorker.jobs.clear
      RepositoryPackagesSyncWorker.jobs.clear
    end
  end
end
