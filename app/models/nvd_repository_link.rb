require 'tempfile'

class NvdRepositoryLink < ApplicationRecord
  belongs_to :advisory

  def self.sync(http: PatchIndex::Http.new)
    connection_pool.with_connection do |db|
      lock = "hashtext('nvd:sync_repository_links')"
      unless db.uncached { db.select_value("SELECT pg_try_advisory_lock(#{lock})") }
        raise IOError, 'Another NVD repository sync is running'
      end
      begin
        raise IOError, 'Import SCANOSS mappings before syncing NVD repository links' unless CpeMapping.exists?
        repositories = CpeMapping::Repology.confirmed_repositories
        Tempfile.create('nvd-links') do |rows|
          write_links(rows, repositories, http) if repositories.any?
          rows.rewind
          transaction do
            delete_all
            rows.each_line.each_slice(500).sum do |batch|
              insert_all!(batch.map { |line| JSON.parse(line) }, returning: false)
              batch.size
            end
          end
        end
      ensure
        db.uncached { db.select_value("SELECT pg_advisory_unlock(#{lock})") }
      end
    end
  end

  def self.write_links(rows, repositories, http)
    by_year = Hash.new { |years, y| years[y] = Hash.new { |cves, id| cves[id] = [] } }
    current_year = Date.current.year
    Advisory.not_withdrawn.select(:id, :uuid, :identifiers).find_each do |advisory|
      [advisory.uuid, *advisory.identifiers].uniq.each do |id|
        match = /\ACVE-(\d{4})-\d{4,}\z/.match(id)
        next unless match
        year = [2002, match[1].to_i].max
        by_year[year][id] << advisory.id if year <= current_year
      end
    end
    return if by_year.empty?
    overrides = AnchoreOverrides.load(http, by_year.values.flat_map(&:keys).to_set)
    by_year.each do |year, advisories|
      YearlyFeed.each(year, http) do |id, configurations|
        next unless (advisory_ids = advisories.fetch(id, nil))
        configurations = JSON.parse(overrides.delete(id)) if overrides.key?(id)
        products = Hash.new { |h, product| h[product] = [] }
        configurations.each do |config|
          next if config['negate']
          keys = config.fetch('nodes').reject { |node| node['negate'] }.flat_map do |node|
            node.fetch('cpeMatch').filter_map do |match|
              match.fetch('criteria').downcase[CpeMapping::PRODUCT_KEY] if match.fetch('vulnerable') == true
            end
          end
          keys.uniq.each { |key| products[key] << config if repositories.key?(key) }
        end
        products.each do |product, evidence|
          advisory_ids.each do |aid|
            rows.puts JSON.generate(advisory_id: aid, cve: id, product_cpe: product,
              repository_url: repositories.fetch(product), configurations: evidence)
          end
        end
      end
    end
  end
end
