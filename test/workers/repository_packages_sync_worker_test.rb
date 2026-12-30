require 'test_helper'

class RepositoryPackagesSyncWorkerTest < ActiveSupport::TestCase
  test "shares lookups but reconciles exclusions, CPE links and stale rows per advisory" do
    Sidekiq::Testing.fake! do
      references = ['https://github.com/example/project/issues/1']
      packages = %w[alpha beta].map { |name| { 'ecosystem' => 'npm', 'package_name' => name, 'versions' => [] } }
      first = create(:advisory, references: references, packages: [packages.first])
      second = create(:advisory, references: references, packages: [packages.last])
      empty = create(:advisory, references: references, packages: [])
      shared = create(:package, ecosystem: 'conda', name: 'alpha')
      cpe = create(:related_package, advisory: first, package: shared, match_kind: 'cpe')
      stale = create(:related_package, advisory: second)
      listing = [{ ecosystem: 'npm', name: 'alpha' }, { ecosystem: 'npm', name: 'beta' },
        { ecosystem: 'conda', name: 'alpha' }]
      lookup = stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
        .to_return(body: listing.to_json, headers: { 'Content-Type' => 'application/json' })

      RepositoryPackagesSyncWorker.new.perform(first.repository_url)

      assert_requested lookup, times: 1
      assert_equal %w[alpha beta], first.related_package_records.order(:name).pluck(:name)
      assert_equal ['conda', 'npm'], second.related_package_records.order(:ecosystem).pluck(:ecosystem)
      assert_equal ['cpe', true, 3], cpe.reload.values_at(:match_kind, :name_match, :repo_package_count)
      assert_equal ['unknown', false], second.related_packages.find_by!(package: shared).values_at(:match_kind, :name_match)
      refute RelatedPackage.exists?(stale.id)
      assert_empty empty.related_packages
    end
  end

  test "an identical listing leaves the stored PostgreSQL rows untouched" do
    Sidekiq::Testing.fake! do
      first = create(:advisory, references: ['https://github.com/example/project'])
      second = create(:advisory, references: first.references)
      create(:package, ecosystem: 'npm', name: 'linked')
      lookup = stub_request(:get, %r{https://packages\.ecosyste\.ms/api/v1/packages/lookup})
        .to_return(body: [{ ecosystem: 'npm', name: 'linked' }].to_json, headers: { 'Content-Type' => 'application/json' })
      worker = RepositoryPackagesSyncWorker.new
      assert_queries_match(/SELECT "packages"\.\* FROM "packages"/, count: 1) do
        worker.perform(first.repository_url)
      end
      links = RelatedPackage.where(advisory_id: [first.id, second.id]).order(:id)
      snapshot = links.pluck(:id, Arel.sql('ctid::text'), :updated_at)
      assert_equal 2, snapshot.size
      travel 1.minute do
        worker.perform(first.repository_url)
        assert_equal snapshot, links.pluck(:id, Arel.sql('ctid::text'), :updated_at)
      end
      assert_requested lookup, times: 2
    end
  end
end
