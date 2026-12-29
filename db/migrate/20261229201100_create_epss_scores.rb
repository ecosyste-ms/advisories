class CreateEpssScores < ActiveRecord::Migration[8.1]
  def change
    create_table :epss_scores, id: :string, primary_key: :cve do |t|
      t.float :probability, null: false
      t.float :percentile, null: false
      t.date :score_date, null: false
    end
  end
end
