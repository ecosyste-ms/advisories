namespace :conda_pypi_mappings do
  desc 'Refresh the Parselmouth mappings used for Conda advisory lookups'
  task sync: :environment do
    puts "Synced #{CondaPypiMapping::Importer.sync} Conda to PyPI mappings"
  end
end
