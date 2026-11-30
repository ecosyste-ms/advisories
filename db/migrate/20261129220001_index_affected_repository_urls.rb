class IndexAffectedRepositoryUrls < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :advisories, :affected_repository_urls, using: :gin, algorithm: :concurrently,
      where: 'affected_repository_urls IS NOT NULL'
  end
end
