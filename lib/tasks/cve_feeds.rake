namespace :cisa_kev do
  task sync: :environment do
    puts "Imported #{CisaKev.sync} KEV entries"
  end
end

namespace :epss do
  task sync: :environment do
    puts "Imported #{EpssScore.sync} EPSS scores"
  end
end
