# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_29_203500) do
  # These are extensions that must be enabled in order to support this database
  enable_extension "pg_catalog.plpgsql"
  enable_extension "pg_stat_statements"
  enable_extension "pg_trgm"

  create_table "advisories", force: :cascade do |t|
    t.float "blast_radius", default: 0.0
    t.jsonb "cached_related_advisories", default: []
    t.string "classification"
    t.datetime "created_at", null: false
    t.float "cvss_score"
    t.string "cvss_vector"
    t.text "description"
    t.float "epss_percentage"
    t.float "epss_percentile"
    t.string "identifiers", default: [], array: true
    t.string "origin"
    t.jsonb "packages", default: []
    t.datetime "published_at"
    t.string "references", default: [], array: true
    t.string "repository_url"
    t.string "severity"
    t.bigint "source_id", null: false
    t.string "source_kind"
    t.string "title"
    t.datetime "updated_at", null: false
    t.string "url"
    t.string "uuid"
    t.datetime "withdrawn_at"
    t.string "affected_repository_urls", array: true
    t.jsonb "osv_cpe_repositories"
    t.jsonb "osv_relationships"
    t.jsonb "osv_git_ranges"
    t.index "((regexp_replace(lower((jsonb_path_query_array(packages, '$[*].\"package_name\"'::jsonpath))::text), '[-_.]+'::text, '-'::text, 'g'::text))::jsonb) jsonb_path_ops", name: "index_advisories_on_folded_package_names", using: :gin
    t.index "lower((repository_url)::text)", name: "index_advisories_on_lower_repository_url"
    t.index ["affected_repository_urls"], name: "index_advisories_on_affected_repository_urls", where: "(affected_repository_urls IS NOT NULL)", using: :gin
    t.index ["published_at"], name: "index_active_advisories_on_published_at_desc", order: "DESC NULLS LAST", where: "(withdrawn_at IS NULL)"
    t.index ["created_at"], name: "index_advisories_on_created_at"
    t.index ["identifiers"], name: "index_advisories_on_identifiers", using: :gin
    t.index ["packages"], name: "index_advisories_on_packages", using: :gin
    t.index ["published_at"], name: "index_advisories_on_published_at"
    t.index ["repository_url", "published_at"], name: "index_advisories_on_repository_url_and_published_at"
    t.index ["severity", "published_at"], name: "index_advisories_on_severity_and_published_at"
    t.index ["source_id"], name: "index_advisories_on_source_id"
    t.index ["updated_at"], name: "index_advisories_on_updated_at"
    t.index ["uuid"], name: "index_advisories_on_uuid", unique: true
  end

  create_table "cisa_kevs", primary_key: "cve", id: :string, force: :cascade do |t|
    t.datetime "released_at", null: false
    t.date "date_added", null: false
    t.string "vendor", null: false
    t.string "product", null: false
    t.text "required_action", null: false
    t.date "due_date", null: false
    t.string "known_ransomware_campaign_use", null: false
  end

  create_table "conda_pypi_mappings", id: false, force: :cascade do |t|
    t.string "channel", null: false
    t.string "name", null: false
    t.string "version", null: false
    t.string "pypi_name", null: false
    t.string "pypi_version", null: false
    t.string "builds", array: true
    t.index ["channel", "name", "version", "pypi_name", "pypi_version"], name: "index_conda_pypi_on_release", unique: true
  end

  create_table "cpe_mappings", primary_key: "product_cpe", id: :text, force: :cascade do |t|
    t.text "purls", null: false, array: true
  end

  create_table "epss_scores", primary_key: "cve", id: :string, force: :cascade do |t|
    t.float "probability", null: false
    t.float "percentile", null: false
    t.date "score_date", null: false
  end

  create_table "exports", force: :cascade do |t|
    t.integer "advisories_count"
    t.string "bucket_name"
    t.datetime "created_at", null: false
    t.string "date"
    t.datetime "updated_at", null: false
  end

  create_table "nvd_repository_links", force: :cascade do |t|
    t.bigint "advisory_id", null: false
    t.string "cve", null: false
    t.string "product_cpe", null: false
    t.string "repository_url", null: false
    t.jsonb "configurations", null: false
    t.index ["advisory_id", "product_cpe", "cve"], name: "idx_on_advisory_id_product_cpe_cve_2d9726938d", unique: true
    t.index ["repository_url", "advisory_id"], name: "index_nvd_repository_links_on_repository_url_and_advisory_id"
  end

  create_table "packages", force: :cascade do |t|
    t.integer "advisories_count", default: 0
    t.datetime "created_at", null: false
    t.boolean "critical", default: false
    t.integer "dependent_packages_count"
    t.integer "dependent_repos_count"
    t.string "description"
    t.bigint "downloads"
    t.string "downloads_period"
    t.string "ecosystem"
    t.datetime "last_synced_at"
    t.string "latest_release_number"
    t.string "name"
    t.string "owner"
    t.string "package_etag"
    t.string "registry_url"
    t.jsonb "repo_metadata"
    t.string "repository_url"
    t.datetime "updated_at", null: false
    t.string "version_numbers", default: [], array: true
    t.integer "versions_count"
    t.string "versions_etag"
    t.index "ecosystem, lower((name)::text)", name: "index_packages_on_ecosystem_and_lower_name"
    t.index "ecosystem, regexp_replace(lower((name)::text), '[-_.]+'::text, '-'::text, 'g'::text)", name: "index_packages_on_ecosystem_and_folded_name"
    t.index ["advisories_count"], name: "index_packages_on_advisories_count"
    t.index ["ecosystem", "name"], name: "index_packages_on_ecosystem_and_name", unique: true
    t.index ["owner"], name: "index_packages_on_owner"
  end

  create_table "patch_bodies", primary_key: "sha256", id: :string, force: :cascade do |t|
    t.binary "contents", null: false
    t.check_constraint "encode(sha256(contents), 'hex'::text) = sha256::text", name: "patch_body_matches_digest"
  end

  create_table "patch_occurrences", force: :cascade do |t|
    t.bigint "patch_id", null: false
    t.bigint "patch_release_id", null: false
    t.string "name", null: false
    t.integer "position", null: false
    t.string "source_url", null: false
    t.string "advisory_ids", default: [], null: false, array: true
    t.jsonb "declaration", default: {}, null: false
    t.index ["advisory_ids"], name: "index_patch_occurrences_on_advisory_ids", using: :gin
    t.index ["patch_id"], name: "index_patch_occurrences_on_patch_id"
    t.index ["patch_release_id", "name"], name: "index_patch_occurrences_on_patch_release_id_and_name", unique: true
  end

  create_table "patch_releases", force: :cascade do |t|
    t.string "distribution", null: false
    t.string "package_name", null: false
    t.string "version", null: false
    t.string "upstream_version"
    t.string "repository_url"
    t.string "upstream_ecosystem"
    t.string "upstream_package_name"
    t.string "source_url", null: false
    t.string "sync_sha256"
    t.string "last_error"
    t.jsonb "metadata", default: {}, null: false
    t.datetime "imported_at"
    t.index ["distribution", "package_name", "version"], name: "idx_on_distribution_package_name_version_a37dda4bf7", unique: true
    t.index ["repository_url"], name: "index_patch_releases_on_repository_url"
    t.index ["upstream_ecosystem", "upstream_package_name"], name: "idx_on_upstream_ecosystem_upstream_package_name_b191baea66"
  end

  create_table "patches", force: :cascade do |t|
    t.string "sha256", null: false
    t.integer "byte_size", null: false
    t.jsonb "headers", default: {}, null: false
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["sha256"], name: "index_patches_on_sha256", unique: true
  end

  create_table "registries", force: :cascade do |t|
    t.datetime "created_at", null: false
    t.boolean "default", default: false
    t.string "ecosystem"
    t.string "github"
    t.string "icon_url"
    t.json "metadata", default: {}
    t.string "name"
    t.integer "packages_count", default: 0
    t.string "purl_type"
    t.datetime "updated_at", null: false
    t.string "url"
  end

  create_table "related_packages", force: :cascade do |t|
    t.bigint "advisory_id", null: false
    t.datetime "created_at", null: false
    t.string "match_kind"
    t.boolean "name_match", default: false
    t.bigint "package_id", null: false
    t.boolean "repo_fork"
    t.integer "repo_package_count"
    t.datetime "updated_at", null: false
    t.index ["advisory_id", "package_id"], name: "index_related_packages_on_advisory_id_and_package_id", unique: true
    t.index ["package_id"], name: "index_related_packages_on_package_id"
  end

  create_table "sources", force: :cascade do |t|
    t.integer "advisories_count", default: 0
    t.datetime "created_at", null: false
    t.string "kind"
    t.json "metadata", default: {}
    t.string "name"
    t.datetime "updated_at", null: false
    t.string "url"
  end

  add_foreign_key "advisories", "sources"
  add_foreign_key "nvd_repository_links", "advisories", on_delete: :cascade
  add_foreign_key "patch_bodies", "patches", column: "sha256", primary_key: "sha256", on_delete: :cascade
  add_foreign_key "patch_occurrences", "patch_releases"
  add_foreign_key "patch_occurrences", "patches"
  add_foreign_key "related_packages", "advisories"
  add_foreign_key "related_packages", "packages"
end
