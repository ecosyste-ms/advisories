namespace :cpe_mappings do
  desc 'Refresh local CPE product mappings from the SCANOSS snapshot'
  task sync: :environment do
    count = CpeMapping::Importer.sync { CpeMapping::PackageLinks.new.sync }
    puts "Imported #{count} CPE products" if count.positive?
  end

  desc 'Refresh related packages from OSV Git ranges and the local CPE mappings'
  task link_packages: :environment do
    CpeMapping::Importer.with_sync_lock { CpeMapping::PackageLinks.new.sync }
  end
end
