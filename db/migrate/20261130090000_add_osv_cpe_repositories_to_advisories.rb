class AddOsvCpeRepositoriesToAdvisories < ActiveRecord::Migration[8.1]
  def change
    add_column :advisories, :osv_cpe_repositories, :jsonb
  end
end
