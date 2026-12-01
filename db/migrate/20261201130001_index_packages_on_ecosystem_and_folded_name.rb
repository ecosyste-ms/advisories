class IndexPackagesOnEcosystemAndFoldedName < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :packages, "ecosystem, regexp_replace(lower(name), '[-_.]+', '-', 'g')",
      name: :index_packages_on_ecosystem_and_folded_name, algorithm: :concurrently
  end
end
