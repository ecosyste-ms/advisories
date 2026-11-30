class CreateCpeMappings < ActiveRecord::Migration[8.1]
  def change
    create_table :cpe_mappings, primary_key: :product_cpe, id: :text do |t|
      t.text :purls, array: true, null: false
    end
  end
end
