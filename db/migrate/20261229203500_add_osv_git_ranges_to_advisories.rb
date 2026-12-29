class AddOsvGitRangesToAdvisories < ActiveRecord::Migration[8.1]
  def change
    add_column :advisories, :osv_git_ranges, :jsonb
  end
end
