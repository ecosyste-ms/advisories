module DistributionFeed
  OPERATORS = { 'lt' => '<', 'le' => '<=', 'gt' => '>', 'ge' => '>=', 'eq' => '=' }.freeze

  def sync_advisories
    data = PatchIndex::Http.new(interval: 0).get(self.class::FEED, limit: 64.megabytes)
    checksum = Digest::SHA256.hexdigest(data)
    key = ['distribution_feed', source.id, source.kind]
    return 0 if Rails.cache.read(key) == checksum

    count = each_record(data).each_slice(200).sum { |batch| save_records(batch) }
    Rails.cache.write(key, checksum, expires_in: 1.day)
    count
  end

  def save_records(batch)
    changed = []
    previous_cves = []
    Advisory.transaction do
      records = source.advisories.where(uuid: batch.pluck(:uuid)).order(:id).lock.index_by(&:uuid)
      batch.each do |attributes|
        uuid = attributes[:uuid]
        record = records[uuid]
        if attributes[:withdrawn_at]
          next if !record || record.withdrawn_at
        else
          record ||= Advisory.new(source: source, uuid: uuid)
          # Both feeds date revisions to the day, including same-day corrections.
          packages = record.packages.map { |pkg| pkg.except('statistics', 'affected_versions', 'unaffected_versions') }
          attributes = attributes.except(:packages) if packages == attributes[:packages].as_json
        end
        record.assign_attributes(attributes)
        next unless record.changed?

        previous_cves.concat(record.identifiers_in_database.to_a.grep(/\ACVE-/))
        record.save!(touch: false)
        record.cache_affected_versions! if record.saved_change_to_packages?
        changed << uuid
      end
      refresh_related(changed, previous_cves) if changed.any?
    end
    changed.size
  end

  def package_entries(groups)
    groups.map do |name, versions|
      { ecosystem: source.kind, package_name: name, versions: versions.uniq }
    end
  end
end
