class CreateNvdRepositoryLinks < ActiveRecord::Migration[8.1]
  def change
    create_table :nvd_repository_links do |t|
      t.references :advisory, null: false, index: false, foreign_key: { on_delete: :cascade }
      t.string :cve, null: false
      t.string :product_cpe, null: false
      t.string :repository_url, null: false
      t.jsonb :configurations, null: false
      t.index [:advisory_id, :product_cpe, :cve], unique: true
      t.index [:repository_url, :advisory_id]
    end
  end
end
