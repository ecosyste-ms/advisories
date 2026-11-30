namespace :cpe_mappings do
  desc 'Refresh local CPE product mappings from the SCANOSS snapshot'
  task sync: :environment do
    puts "Imported #{CpeMapping::Importer.sync} CPE products"
  end
end
