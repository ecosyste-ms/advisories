namespace :nvd do
  desc 'Link existing advisories to reviewed repositories using NVD affected products'
  task sync_repository_links: :environment do
    puts "Synced #{NvdRepositoryLink.sync} NVD repository links"
  end
end
