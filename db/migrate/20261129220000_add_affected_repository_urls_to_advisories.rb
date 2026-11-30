class AddAffectedRepositoryUrlsToAdvisories < ActiveRecord::Migration[8.1]
  def change
    add_column :advisories, :affected_repository_urls, :string, array: true
  end
end
