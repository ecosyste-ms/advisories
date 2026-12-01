class CreateCondaPypiMappings < ActiveRecord::Migration[8.1]
  def change
    create_table :conda_pypi_mappings, id: false do |t|
      t.string :channel, null: false
      t.string :name, null: false
      t.string :version, null: false
      t.string :pypi_name, null: false
      t.string :pypi_version, null: false
      t.string :builds, array: true
      t.index [:channel, :name, :version, :pypi_name, :pypi_version], unique: true, name: :index_conda_pypi_on_release
    end
  end
end
