class IndexAdvisoriesOnFoldedPackageNames < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :advisories,
      "(regexp_replace(lower(jsonb_path_query_array(packages, '$[*].package_name')::text), '[-_.]+', '-', 'g')::jsonb) jsonb_path_ops",
      using: :gin, name: :index_advisories_on_folded_package_names, algorithm: :concurrently
  end
end
