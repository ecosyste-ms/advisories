class CreateCisaKevs < ActiveRecord::Migration[8.1]
  def change
    create_table :cisa_kevs, id: :string, primary_key: :cve do |t|
      t.datetime :released_at, null: false
      t.date :date_added, null: false
      t.string :vendor, null: false
      t.string :product, null: false
      t.text :required_action, null: false
      t.date :due_date, null: false
      t.string :known_ransomware_campaign_use, null: false
    end
  end
end
