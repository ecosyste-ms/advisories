class RemoveLowerPackageNamesIndexFromAdvisories < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    remove_index :advisories, "(lower(jsonb_path_query_array(packages, '$[*].package_name')::text)::jsonb) jsonb_path_ops",
      using: :gin, name: :index_advisories_on_lower_package_names, algorithm: :concurrently
  end
end
