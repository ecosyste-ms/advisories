require 'tempfile'

module Sources
  class Osv < Base
    BASE_URL = 'https://storage.googleapis.com/osv-vulnerabilities'.freeze
    # A distribution's export covers every release. Only packages in the listed
    # OSV ecosystem are kept, stored under the ecosystem it maps to.
    EXPORTS = {
      'CRAN' => { 'CRAN' => 'cran' },
      'Debian' => { 'Debian:13' => 'debian' },
      'Alpine' => { "Alpine:v#{Registry::ALPINE_RELEASE}" => 'alpine' },
      'Ubuntu' => { 'Ubuntu:24.04:LTS' => 'ubuntu' },
      'Julia' => { 'Julia' => 'julia' },
      'opam' => { 'opam' => 'opam' },
      'Hackage' => { 'Hackage' => 'hackage' },
      'GHC' => { 'GHC' => 'ghc' },
      'Maven' => { 'Maven' => 'maven' },
      'Go' => { 'Go' => 'go' },
      'crates.io' => { 'crates.io' => 'cargo' },
      'PyPI' => { 'PyPI' => 'pypi' },
      'GIT' => {}
    }.freeze
    # Some exports also contain advisories issued by other databases.
    ID_PREFIXES = { 'Go' => 'GO-', 'Maven' => 'GRADLE-', 'crates.io' => 'RUSTSEC-', 'PyPI' => 'PYSEC-' }.freeze
    FUNCTION_EXPORTS = %w[Go crates.io PyPI].freeze
    PACKAGE_ECOSYSTEMS = EXPORTS.values.reduce({}, :merge).freeze
    ARCHIVE_LIMIT = 4.gigabytes
    RECORD_LIMIT = 64.megabytes
    # Past this many changed records, one archive download is cheaper than fetching each.
    INCREMENTAL_LIMIT = 2000
    BATCH_SIZE = 500
    CVSS_TYPES = %w[CVSS_V4 CVSS_V3 CVSS_V2].freeze

    def initialize(source, http: PatchIndex::Http.new(interval: 0), batch_size: BATCH_SIZE)
      super(source)
      @http = http
      @batch_size = batch_size
    end

    def sync_advisories
      with_sync_lock { EXPORTS.keys.sum { |export| sync_export(export) } }
    end

    def backfill_affected_details
      with_sync_lock(raise_if_busy: true) do
        FUNCTION_EXPORTS.sum do |export|
          each_archive_record(export).each_slice(@batch_size).sum do |records|
            backfill_affected_batch(records)
          end
        end
      end
    end

    def backfill_affected_batch(records)
      details = records.each_with_object({}) do |record, rows|
        packages = affected_details(record[:affected] || [], record[:id])
        rows[record[:id]] = [Time.iso8601(record[:modified]).floor(6), packages] if packages.any?
      end
      return 0 if details.empty?

      # Package workers also update this JSON, so read and merge under a row lock.
      Advisory.transaction do
        rows = source.advisories.where(uuid: details.keys).select(:id, :uuid, :updated_at, :packages).order(:id).lock
        rows.count do |row|
          revision, packages = details.fetch(row.uuid)
          next unless row.updated_at == revision

          row.packages.each do |package|
            key = Package.identity_key(package['ecosystem'], package['package_name'])
            package['osv_affected'] ||= packages[key] if packages.key?(key)
          end
          row.packages_changed? && row.update_columns(packages: row.packages)
        end
      end
    end

    def backfill_git_ranges
      with_sync_lock(raise_if_busy: true) do
        each_archive_record('GIT').each_slice(@batch_size).sum do |records|
          missing = source.advisories.where(osv_git_ranges: nil, uuid: records.map { |record| advisory_uuid(record[:id]) })
          revisions = missing.pluck(:uuid, :updated_at).to_h
          updates = records.each_with_object({}) do |record, rows|
            uuid = advisory_uuid(record[:id])
            next unless revisions[uuid] == Time.iso8601(record[:modified]).floor(6)

            ranges = commit_ranges(git_ranges_for(record[:affected] || []))
            rows[uuid] = ranges if ranges
          end
          next 0 if updates.empty?

          missing.where(uuid: updates.keys).update_all(['osv_git_ranges = ?::jsonb -> uuid', updates.to_json])
        end
      end
    end

    def reprocess(export)
      EXPORTS.fetch(export)
      with_sync_lock(raise_if_busy: true) do
        enqueued = Set.new
        count = each_archive_record(export).each_slice(@batch_size).sum do |records|
          scope = source.advisories.where(uuid: records.map { |record| advisory_uuid(record[:id]) })
          missing = scope.where("NOT jsonb_path_exists(packages, '$[*].osv_versions')").pluck(:uuid).to_set
          imported = import_records(records, scope: scope, missing_versions: missing, enqueued: enqueued)
          imported + backfill_relationships(scope, records)
        end
        source.update_column(:advisories_count, source.advisories.count)
        count
      end
    end

    # Same-revision relationship updates need no package jobs or cache rebuilds.
    def backfill_relationships(scope, records)
      missing = scope.where(osv_relationships: nil)
      revisions = missing.pluck(:uuid, :updated_at).to_h
      updates = records.each_with_object({}) do |record, rows|
        uuid = advisory_uuid(record[:id])
        next unless revisions[uuid] == Time.iso8601(record[:modified]).floor(6)

        rows[uuid] = relationships(record)
      end
      return 0 if updates.empty?

      missing.where(uuid: updates.keys).update_all(['osv_relationships = ?::jsonb -> uuid', updates.to_json])
    end

    def with_sync_lock(raise_if_busy: false)
      Advisory.connection_pool.with_connection do |db|
        locked = db.uncached { db.select_value("SELECT pg_try_advisory_lock(hashtext('advisories:sync:osv'))") }
        raise 'OSV sync already running' if !locked && raise_if_busy
        return 0 unless locked
        begin
          yield
        ensure
          db.uncached { db.select_value("SELECT pg_advisory_unlock(hashtext('advisories:sync:osv'))") }
        end
      end
    end

    def sync_export(export)
      index = modified_index(export)
      if index.empty?
        Rails.logger.warn "Skipping empty OSV #{export} index"
        return 0
      end
      since = source.metadata.dig('osv_synced', export)&.then { |time| Time.iso8601(time) }
      if export == 'GIT'
        linked = source.advisories.where.not(affected_repository_urls: nil)
          .pluck(:uuid, :updated_at, Arel.sql('osv_cpe_repositories IS NULL'))
          .to_h { |uuid, updated_at, needs_backfill| [uuid, [updated_at, needs_backfill]] }
        reconciled, complete = reconcile_missing_records(export, index, linked.keys)
        # An entry can return to the index with a revision older than the checkpoint.
        pending = index.select do |modified, id|
          stored, needs_backfill = linked[advisory_uuid(id)]
          revision = modified.floor(6)
          stored.nil? || stored < revision || (needs_backfill && stored == revision)
        end
      else
        ecosystem = EXPORTS.fetch(export).values.sole
        active = source.advisories.not_withdrawn.ecosystem(ecosystem).pluck(:uuid)
        reconciled, complete = reconcile_missing_records(export, index, active)
        return 0 unless complete

        pending = since ? index.take_while { |modified, _| modified > since } : index
      end
      count = reconciled
      if pending.any?
        records = if since && pending.size <= INCREMENTAL_LIMIT
          pending.reverse_each.lazy.map { |_, id| fetch_record(export, id) }
        else
          each_archive_record(export)
        end
        count += import_records(records)
        # Bulk inserts skip the counter cache.
        source.update_column(:advisories_count, source.advisories.count)
      end
      if complete && (since.nil? || index.first.first > since)
        synced = source.metadata.fetch('osv_synced', {}).merge(export => index.first.first.iso8601(9))
        source.update!(metadata: source.metadata.merge('osv_synced' => synced))
      end
      Rails.logger.info "Synced #{count} OSV advisories for #{export}" if pending.any? || count.positive?
      count
    rescue IOError, JSON::ParserError, ArgumentError => e
      Rails.logger.error "OSV sync for #{export} stopped: #{e.class}: #{e.message}"
      0
    end

    def import_records(records, scope: source.advisories, missing_versions: Set.new, enqueued: Set.new)
      known = scope.pluck(:uuid, :id, :updated_at, Arel.sql('affected_repository_urls IS NOT NULL AND osv_cpe_repositories IS NOT NULL'))
        .to_h { |uuid, id, updated_at, has_repos| [uuid, [id, updated_at, has_repos]] }
      count = 0
      mapped = records.lazy.filter_map { |osv| map_advisory(osv) || retire(osv, known) }
      mapped.each_slice(@batch_size) do |batch|
        saved = save_batch(batch, known, missing_versions)
        next if saved.empty?
        # Follow-up work runs with its batch, so a later failure cannot strand it.
        enqueue_follow_up(saved, enqueued)
        count += saved.size
      end
      count
    end

    def accepted_id?(export, id)
      raise IOError, "Missing ID in OSV #{export} export" unless id.is_a?(String) && id.present?
      prefix = ID_PREFIXES[export]
      prefix.nil? || id.start_with?(prefix)
    end

    # Newest first, as published.
    def modified_index(export)
      @http.get("#{BASE_URL}/#{export}/modified_id.csv").each_line(chomp: true).filter_map do |line|
        next if line.blank?
        modified, id = line.split(',', 2)
        [Time.iso8601(modified), id] if accepted_id?(export, id)
      end
    end

    def fetch_record(export, id)
      record = JSON.parse(@http.get("#{BASE_URL}/#{export}/#{URI.encode_uri_component(id)}.json", limit: RECORD_LIMIT), symbolize_names: true)
      raise IOError, "Unexpected OSV record for #{id}" unless record[:id] == id
      record
    end

    def reconcile_missing_records(export, index, linked)
      present = index.map { |_, id| advisory_uuid(id) }
      missing = linked - present
      return [0, true] if missing.empty?
      if missing.size > [1, linked.size * 0.05].max
        Rails.logger.warn "Skipping OSV #{export} removals: #{missing.size} of #{linked.size} linked advisories missing from index"
        return [0, false]
      end

      candidates = source.advisories.where(uuid: missing)
      if export == 'GIT'
        records = missing.lazy.filter_map { |uuid| fetch_missing_record(uuid) }
        [import_records(records, scope: candidates), true]
      else
        [candidates.find_each.count { |advisory| confirm_withdrawal(advisory) }, true]
      end
    end

    def confirm_withdrawal(advisory)
      record = fetch_missing_record(advisory.uuid)
      return unless record && record[:withdrawn].is_a?(String)

      modified = Time.iso8601(record[:modified])
      return unless modified.floor(6) > advisory.updated_at

      withdraw(advisory, Time.iso8601(record[:withdrawn]), modified)
      true
    rescue ArgumentError => e
      Rails.logger.warn "Invalid OSV withdrawal for #{advisory.uuid}: #{e.message}"
      false
    end

    def fetch_missing_record(uuid)
      id = uuid.sub(/\AOSV-(?=EEF-|CPANSA-)/, '')
      url = "https://api.osv.dev/v1/vulns/#{URI.encode_uri_component(id)}"
      record = JSON.parse(@http.get(url, limit: RECORD_LIMIT), symbolize_names: true)
      unless record.is_a?(Hash) && record[:id] == id && record[:modified].is_a?(String) &&
          (record[:affected].is_a?(Array) || record[:withdrawn].present?)
        raise IOError, "Incomplete OSV record for #{id}"
      end
      record
    rescue IOError, JSON::ParserError => e
      Rails.logger.warn "Could not confirm OSV change for #{id}: #{e.message}"
      nil
    end

    def each_archive_record(export)
      return enum_for(__method__, export) unless block_given?

      Tempfile.create(['osv', '.zip'], binmode: true) do |file|
        @http.download("#{BASE_URL}/#{export}/all.zip", file, limit: ARCHIVE_LIMIT)
        file.flush
        PatchIndex::ArchiveReader.open(file.path) do |archive|
          archive.each do |entry|
            next unless entry.regular? && entry.name.end_with?('.json')
            record = JSON.parse(entry.read(RECORD_LIMIT), symbolize_names: true)
            yield record if accepted_id?(export, record[:id])
          end
        end
      end
    end

    # Queues the package and related-package syncs. If the queue cannot be reached, the batch is
    # marked stale so the next run writes it again and repeats its follow-up work.
    def enqueue_follow_up(saved, enqueued)
      packages = saved.flat_map { |_, keys, _| keys }.select { |key| enqueued.add?(key) }
      PackageSyncWorker.perform_bulk(packages) if packages.any?
      with_repository = saved.select(&:last).map(&:first)
      if with_repository.any?
        RelatedPackagesSyncWorker.perform_bulk(source.advisories.where(uuid: with_repository).pluck(:id).zip)
      end
    rescue StandardError
      source.advisories.where(uuid: saved.map(&:first)).update_all(updated_at: Time.at(0))
      raise
    end

    # Inserts new advisories in one statement and updates changed ones.
    # Returns the UUID, package keys and whether to enqueue a related-package sync.
    def save_batch(batch, known, missing_versions)
      # The GIT export may already have stored this revision without its PyPI package.
      pysec = batch.pluck(:uuid).select { |uuid| uuid.start_with?(ID_PREFIXES['PyPI']) && known.key?(uuid) }
      missing_packages = source.advisories.where(uuid: pysec).where("packages = '[]'::jsonb").pluck(:uuid).to_set
      batch = batch.reject do |advisory|
        next unless (stored = known[advisory[:uuid]])
        _, stored_at, has_repos = stored
        modified = advisory[:updated_at].floor(6)
        next true if stored_at > modified
        next false if missing_packages.include?(advisory[:uuid]) && advisory[:packages].any?
        next false if missing_versions.include?(advisory[:uuid]) && advisory[:packages].any? { |pkg| pkg[:osv_versions] }
        stored_at == modified && (has_repos || advisory[:affected_repository_urls].nil?)
      end
      fresh, changed = batch.partition { |advisory| known[advisory[:uuid]].nil? }
      unchanged_inputs = Set.new
      now = Time.current
      if fresh.any?
        # Package records arrive later, from the package sync, which fills these in.
        rows = fresh.map do |advisory|
          packages = advisory[:packages].map { |package| package.merge(affected_versions: [], unaffected_versions: []) }
          advisory.merge(source_id: source.id, created_at: now, packages: packages)
        end
        Advisory.insert_all(rows)
        cache_known_packages(fresh)
      end
      previous_cves = source.advisories.where(uuid: changed.pluck(:uuid)).pluck(:identifiers).flatten.grep(/\ACVE-/)
      changed.each do |advisory|
        record = Advisory.find(known.fetch(advisory[:uuid]).first)
        previous = record.related_package_inputs
        retrying = record.updated_at == Time.at(0)
        record.update_from_import(advisory.except(:uuid))
        unchanged_inputs << record.uuid if !retrying && previous == record.related_package_inputs
        record.cache_affected_versions!
      end
      refresh_related(batch.pluck(:uuid), previous_cves)
      batch.map do |advisory|
        keys = advisory[:packages].map { |package| package.values_at(:ecosystem, :package_name) }
        [advisory[:uuid], keys, keys.any? && advisory[:repository_url].present? && !unchanged_inputs.include?(advisory[:uuid])]
      end
    end

    # A package that has already synced will not refresh these advisories unless its version list changes.
    def cache_known_packages(fresh)
      keys = fresh.flat_map { |advisory| advisory[:packages].map { |package| package.values_at(:ecosystem, :package_name) } }.uniq
      synced = Package.for_identities(keys).where.not(last_synced_at: nil).pluck(:ecosystem, :name).to_set
      return if synced.empty?

      uuids = fresh.select { |advisory| advisory[:packages].any? { |package| synced.include?(package.values_at(:ecosystem, :package_name)) } }.pluck(:uuid)
      source.advisories.where(uuid: uuids).find_each(&:cache_affected_versions!)
    end

    # Withdraw records that no longer name a tracked package or Git repository.
    def retire(osv, known)
      id, stored_at = known[advisory_uuid(osv[:id])]
      modified = Time.iso8601(osv[:modified])
      return unless id && stored_at < modified.floor(6)

      withdraw(Advisory.find(id), osv[:withdrawn] || modified, modified)
      nil
    end

    def withdraw(advisory, withdrawn_at, modified)
      advisory.update_from_import(withdrawn_at: withdrawn_at, updated_at: modified,
        repository_url: nil, affected_repository_urls: nil, osv_cpe_repositories: nil, osv_git_ranges: nil)
    end

    def git_ranges_for(affected)
      affected.flat_map do |entry|
        Array(entry[:ranges]).filter_map do |range|
          next unless range[:type] == 'GIT' && range[:repo].present?

          entry[:package] ? range.merge(package: entry[:package]) : range
        end
      end
    end

    def commit_ranges(ranges)
      ranges.filter_map do |range|
        range.slice(:type, :repo, :events, :package) if range[:events].present?
      end.presence
    end

    def map_advisory(osv)
      affected = osv[:affected] || []
      packages = extract_packages(affected, osv[:id])
      git_ranges = git_ranges_for(affected)
      git_urls = git_ranges.pluck(:repo).uniq
      return if packages.empty? && git_urls.empty?

      vector, score = cvss(osv[:severity])
      {
        uuid: advisory_uuid(osv[:id]),
        url: (osv[:references] || []).find { |reference| reference[:type] == 'ADVISORY' }&.dig(:url) || "https://osv.dev/vulnerability/#{osv[:id]}",
        title: osv[:summary].presence || osv[:details].to_s.squish.truncate(120).presence,
        description: osv[:details],
        origin: 'OSV',
        severity: severity_from_score(score),
        published_at: osv[:published],
        updated_at: Time.iso8601(osv[:modified]),
        withdrawn_at: osv[:withdrawn],
        cvss_score: score,
        cvss_vector: vector,
        references: (osv[:references] || []).filter_map { |reference| reference[:url] },
        source_kind: 'osv',
        identifiers: [osv[:id], *osv[:aliases], *osv[:upstream]].compact.uniq,
        osv_relationships: relationships(osv),
        repository_url: git_repository(git_urls),
        affected_repository_urls: git_urls.map { |url| Advisory.git_repository_key(url) }.uniq.presence,
        osv_cpe_repositories: cpe_repositories(git_ranges),
        osv_git_ranges: commit_ranges(git_ranges),
        packages: packages
      }
    end

    def relationships(osv)
      aliases = [osv[:id], *osv[:aliases]].compact.uniq - [advisory_uuid(osv[:id])]
      { aliases: aliases, upstream: osv[:upstream].presence, related: osv[:related].presence }.compact
    end

    def cpe_repositories(ranges)
      return if ranges.empty?

      ranges.each_with_object({}) do |range, products|
        details = range[:database_specific]
        next unless details.is_a?(Hash)
        names = Array(details[:extracted_events]).filter_map { |event| event[:cpe] if event.is_a?(Hash) }
        names << details[:cpe] if details[:cpe]
        names.each do |name|
          next unless name.is_a?(String)
          product = CpeMapping::NAME.match(name)&.[](1)
          next unless product
          repos = products[product.downcase] ||= []
          repo = Advisory.git_repository_key(range[:repo])
          repos << repo unless repos.include?(repo)
        end
      end
    end

    # The repository the record's GIT ranges name, when they agree on one.
    def git_repository(urls)
      repositories = urls.filter_map { |url| URLParser.try_all(url) }.uniq
      repositories.first if repositories.one?
    end

    # These ID spaces are also imported directly from their issuing source.
    def advisory_uuid(id)
      id.start_with?('EEF-', 'CPANSA-') ? "OSV-#{id}" : id
    end

    # Returns the first vector the scorer accepts, newest CVSS version first.
    def cvss(severity)
      Array(severity).sort_by { |entry| CVSS_TYPES.index(entry[:type]) || CVSS_TYPES.size }.each do |entry|
        score = parse_cvss_score(entry[:score])
        return [entry[:score], score] if score
      end
      nil
    end

    def affected_details(affected, id)
      entries = affected.select do |entry|
        ecosystem = entry.dig(:package, :ecosystem)
        FUNCTION_EXPORTS.include?(ecosystem) && accepted_id?(ecosystem, id) && entry.dig(:package, :name).present?
      end
      groups = entries.group_by do |entry|
        package = entry[:package]
        Package.identity_key(PACKAGE_ECOSYSTEMS.fetch(package[:ecosystem]), package[:name])
      end
      groups.filter_map do |key, group|
        next unless group.any? { |entry| function_or_platform_data?(entry[:ecosystem_specific]) }

        # The same package can have different symbols on different release branches.
        [key, group.map { |entry| entry.slice(:ranges, :versions, :ecosystem_specific) }]
      end.to_h
    end

    def function_or_platform_data?(data)
      return false unless data.is_a?(Hash)

      data.values_at(:imports, :symbols, :goos, :goarch, :affected_functions).any?(&:present?) ||
        (data[:affects].is_a?(Hash) && data[:affects].values_at(:functions, :os, :arch).any?(&:present?))
    end

    def extract_packages(affected, id)
      details = affected_details(affected, id)
      affected.each_with_object({}) do |entry, packages|
        package_ecosystem = entry.dig(:package, :ecosystem)
        ecosystem = PACKAGE_ECOSYSTEMS[package_ecosystem]
        name = entry.dig(:package, :name)
        next unless ecosystem && name.present? && accepted_id?(package_ecosystem, id)

        listed = Array(entry[:versions]).select { |version| version.is_a?(String) && version.present? }
        versions = Array(entry[:ranges]).flat_map do |range|
          version_ranges(range) { |version| listed << version if ecosystem == 'pypi' }
        end
        next if versions.empty? && listed.empty? && ecosystem != 'pypi'
        name = Package.fold_name(ecosystem, name) if ecosystem == 'pypi'

        uuid = ecosystem == 'julia' ? PurlParser.parse(entry.dig(:package, :purl))&.dig(:uuid) : nil
        package = packages[[ecosystem, name, uuid]] ||= { ecosystem: ecosystem, package_name: name, versions: [] }
        package[:osv_affected] = details[[ecosystem, name]] if details.key?([ecosystem, name])
        package[:uuid] = uuid if uuid
        if ecosystem == 'cargo'
          informational = entry.dig(:database_specific, :informational)
          package[:informational] = informational if informational.is_a?(String) && informational.present?
        end
        package[:versions] |= versions
        package[:osv_versions] = Array(package[:osv_versions]) | listed if listed.any?
      end.values
    end

    def version_ranges(range)
      return [] unless %w[ECOSYSTEM SEMVER].include?(range[:type])

      introduced = nil
      ranges = []
      (range[:events] || []).each do |event|
        if event[:introduced]
          introduced = event[:introduced]
        elsif introduced && (event[:fixed] || event[:last_affected])
          ranges << { vulnerable_version_range: range_string(introduced, event), first_patched_version: event[:fixed] }
          introduced = nil
        elsif event[:last_affected] && block_given?
          # PyPA sometimes lists more affected releases without a new lower bound.
          yield event[:last_affected]
        end
      end
      ranges << { vulnerable_version_range: range_string(introduced, {}), first_patched_version: nil } if introduced
      ranges
    end

    def range_string(introduced, event)
      upper = event[:fixed] ? "< #{event[:fixed]}" : ("<= #{event[:last_affected]}" if event[:last_affected])
      lower = ">= #{introduced}" unless introduced == '0' && upper
      [lower, upper].compact.join(', ')
    end
  end
end
