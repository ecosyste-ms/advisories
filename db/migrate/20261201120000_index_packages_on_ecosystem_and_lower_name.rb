class IndexPackagesOnEcosystemAndLowerName < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :packages, 'ecosystem, lower(name)', name: :index_packages_on_ecosystem_and_lower_name, algorithm: :concurrently
  end
end
