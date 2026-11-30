class IndexAdvisoriesOnLowerRepositoryUrl < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :advisories, 'lower(repository_url)', name: :index_advisories_on_lower_repository_url, algorithm: :concurrently
  end
end
