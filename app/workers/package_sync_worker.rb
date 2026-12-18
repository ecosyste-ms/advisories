class PackageSyncWorker
  include Sidekiq::Worker
  sidekiq_options queue: :packages, retry: 3, lock: :until_executed, lock_expiration: 2.hours.to_i

  def perform(ecosystem, package_name)
    pkg = Package.find_or_create_by_identity(ecosystem, package_name)

    # Sync package data if needed
    version_numbers_before = pkg.version_numbers
    pkg.sync if pkg.last_synced_at.nil? || pkg.last_synced_at < 1.day.ago

    versions_changed = pkg.version_numbers != version_numbers_before
    statistics = pkg.advisory_statistics
    if versions_changed || statistics
      key = Package.identity_key(pkg.ecosystem, pkg.name)
      pkg.advisories.select(:id, :packages).find_each do |advisory|
        stale = advisory.packages.any? do |entry|
          Package.identity_key(entry['ecosystem'], entry['package_name']) == key && entry['statistics'] != statistics
        end
        advisory.with_lock { advisory.cache_affected_versions! } if versions_changed || stale
      end
    end

    # Update advisory count
    pkg.update_advisories_count

    # Ping for resync
    pkg.ping_for_resync
  end
end
