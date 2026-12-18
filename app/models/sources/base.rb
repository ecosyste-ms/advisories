require 'cvss_suite'

module Sources
  class Base
    attr_accessor :source

    def initialize(source)
      @source = source
    end

    def self.list
      @sources ||= begin
        Dir[Rails.root.join("app", "models", "sources", "*.rb")].sort.each do |file|
          require file unless file.match(/base\.rb$/)
        end
        Sources.constants
          .reject { |source| source == :Base }
          .map { |sym| "Sources::#{sym}".constantize }
          .sort_by(&:name)
      end
    end

    def self.format_name(source)
      return nil if source.nil?

      find(source).to_s.demodulize
    end

    def self.find(source)
      list.find { |p| p.formatted_name.downcase == source.downcase }
    end

    def self.formatted_name
      to_s.demodulize
    end

    def fetch_advisories
      nil
    end

    def map_advisories(advisories)
      advisories
    end

    def parse_cvss_score(vector)
      return nil unless vector

      cvss = CvssSuite.new(vector)
      return nil unless cvss.valid?

      cvss.overall_score
    end

    def severity_from_score(score)
      return nil unless score

      case score
      when 9.0..10.0 then 'CRITICAL'
      when 7.0...9.0 then 'HIGH'
      when 4.0...7.0 then 'MEDIUM'
      when 0.1...4.0 then 'LOW'
      else nil
      end
    end

    def list_advisories
      map_advisories(fetch_advisories)
    end

    def sync_advisories
      list_advisories.each do |advisory|
        a = source.advisories.find_or_initialize_by(uuid: advisory[:uuid])
        a.assign_attributes(advisory)
        if a.changed?
          previous_cves = a.identifiers_in_database.to_a.grep(/\ACVE-/)
          a.save!
          a.cache_affected_versions!
          refresh_related([a.uuid], previous_cves)
        end
      end
    end

    def refresh_related(uuids, previous_cves)
      changed = source.advisories.where(uuid: uuids)
      cves = changed.pluck(:identifiers).flatten.grep(/\ACVE-/).to_set.merge(previous_cves)
      return if cves.empty?

      Advisory.transaction do
        group = Advisory.where('identifiers && ARRAY[?]::varchar[]', cves.to_a)
        rows = group.or(changed).order(:id).lock.pluck(:id, :uuid, :source_kind, :url, :identifiers, :cached_related_advisories)
        write_related(rows, cves)
      end
    end

    def write_related(rows, cves)
      sharing = Hash.new { |hash, cve| hash[cve] = [] }
      rows.each { |row| row[4].each { |identifier| sharing[identifier] << row if cves.include?(identifier) } }
      updates = rows.filter_map do |row|
        cve = row[4].find { |identifier| identifier.start_with?('CVE-') }
        next if cve && !cves.include?(cve)
        related = sharing[cve].reject { |other| other[0] == row[0] }.map { |other| { 'uuid' => other[1], 'source_kind' => other[2], 'url' => other[3] } }
        [row[0], related] unless related == row[5]
      end
      return if updates.empty?

      db = Advisory.connection
      values = updates.map { |id, related| "(#{id.to_i}, #{db.quote(related.to_json)}::jsonb)" }.join(', ')
      db.execute("UPDATE advisories SET cached_related_advisories = v.related FROM (VALUES #{values}) AS v(id, related) WHERE advisories.id = v.id")
    end
  end
end
