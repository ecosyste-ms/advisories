class PackageSyncWorker
  include Sidekiq::Worker
  sidekiq_options queue: :packages, retry: 3, lock: :until_executed, lock_expiration: 2.hours.to_i

  def perform(ecosystem, package_name)
    pkg = Package.find_or_create_by_identity(ecosystem, package_name)

    version_numbers_before = pkg.version_numbers
    pkg.sync(update_count: false) if pkg.last_synced_at.nil? || pkg.last_synced_at < 1.day.ago
    pkg.refresh_advisories(versions_changed: pkg.version_numbers != version_numbers_before)
    pkg.ping_for_resync
  end
end
