class RepositoryPackagesSyncWorker
  include Sidekiq::Worker
  sidekiq_options queue: :packages, retry: 3, lock: :until_executed, lock_expiration: 2.hours.to_i

  def perform(repository_url)
    return if repository_url.blank?

    listing = nil
    package_ids = {}
    Advisory.with_package_identities.where(repository_url: repository_url).find_each do |advisory|
      listing ||= advisory.repository_package_listing
      advisory.sync_related_packages(listing: listing, package_ids: package_ids)
    end
  end
end
