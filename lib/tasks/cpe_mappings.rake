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

  desc 'Generate the upstream repository mapping from a local Repology SQL dump and the imported SCANOSS data'
  task :generate_repositories, [:dump] => :environment do |_task, args|
    puts "Generated #{CpeMapping::Repology.generate(args.fetch(:dump))} repository mappings"
  end
end
