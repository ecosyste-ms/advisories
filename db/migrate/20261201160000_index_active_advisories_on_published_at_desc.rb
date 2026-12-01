class IndexActiveAdvisoriesOnPublishedAtDesc < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_index :advisories, :published_at, order: { published_at: 'DESC NULLS LAST' }, where: 'withdrawn_at IS NULL',
      name: :index_active_advisories_on_published_at_desc, algorithm: :concurrently
  end
end
