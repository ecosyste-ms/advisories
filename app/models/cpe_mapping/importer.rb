require 'sqlite3'

class CpeMapping::Importer
  ARCHIVE_URL = 'https://raw.githubusercontent.com/scanoss/purl2cpe/main/purl2cpe.db.zip'

  def self.sync
    with_sync_lock do
      begin
        count = refresh
      rescue StandardError
        yield if block_given? && CpeMapping.exists?
        raise
      end
      yield if block_given?
      count
    end
  end

  def self.with_sync_lock
    CpeMapping.connection_pool.with_connection do |db|
      locked = db.uncached { db.select_value("SELECT pg_try_advisory_lock(hashtext('cpe_mappings:sync'))") }
      unless locked
        warn 'Skipping CPE task because another CPE sync holds the lock.'
        next 0
      end
      begin
        yield
      ensure
        db.uncached { db.select_value("SELECT pg_advisory_unlock(hashtext('cpe_mappings:sync'))") }
      end
    end
  end

  def self.refresh
    mappings = Tempfile.create('purl2cpe.zip', binmode: true) do |archive|
      PatchIndex::Http.new.download(ARCHIVE_URL, archive, limit: 256.megabytes)
      archive.flush
      read_archive(archive.path)
    end
    raise IOError, 'No product mappings in SCANOSS snapshot' if mappings.empty?

    CpeMapping.transaction do
      CpeMapping.delete_all
      mappings.each_slice(500) do |batch|
        CpeMapping.insert_all!(batch.map { |product, purls| { product_cpe: product, purls: purls.to_a.sort } })
      end
    end
    mappings.size
  end

  def self.read_archive(path)
    Tempfile.create('purl2cpe.db', binmode: true) do |file|
      PatchIndex::ArchiveReader.open(path) do |archive|
        archive.each do |entry|
          next unless entry.name == 'purl2cpe.db' && entry.regular?
          entry.copy_to(file, 2.gigabytes)
          file.flush
          return read_mappings(file.path)
        end
      end
      raise IOError, 'Missing purl2cpe.db in SCANOSS snapshot'
    end
  end

  def self.read_mappings(path)
    mappings = Hash.new { |hash, key| hash[key] = Set.new }
    SQLite3::Database.open(path, readonly: true) do |db|
      db.execute('PRAGMA trusted_schema = OFF')
      db.execute('SELECT cpe, purl FROM purl2cpe WHERE cpe IS NOT NULL') do |cpe, purl|
        product = cpe[CpeMapping::PRODUCT_KEY]
        next unless product && purl.present?

        purl = purl.sub('pkg:npm/@', 'pkg:npm/%40') if purl.start_with?('pkg:npm/@')
        mappings[product.downcase] << purl
      end
    end
    mappings
  end
end
