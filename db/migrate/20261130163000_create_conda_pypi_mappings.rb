class CreateCondaPypiMappings < ActiveRecord::Migration[8.1]
  def change
    create_table :conda_pypi_mappings, id: false do |t|
      t.string :channel, null: false
      t.string :name, null: false
      t.string :version, null: false
      t.string :build, null: false
      t.string :archive_type, null: false
      t.string :sha256, null: false
      t.string :pypi_name, null: false
      t.string :pypi_version, null: false
      t.index [:channel, :name, :version, :build], name: :index_conda_pypi_on_package
      t.index [:channel, :sha256, :pypi_name, :pypi_version], unique: true, name: :index_conda_pypi_on_artifact
    end
  end
end
