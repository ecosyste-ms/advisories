class AddOsvRelationshipsToAdvisories < ActiveRecord::Migration[8.1]
  def change
    add_column :advisories, :osv_relationships, :jsonb
  end
end
