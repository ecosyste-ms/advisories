require 'zlib'

class NvdRepositoryLink::YearlyFeed
  BASE = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0'
  # Emit one CVE at a time. The largest annual feeds exceed half a gigabyte uncompressed.
  RECORDS = 'fromstream(2 | truncate_stream(inputs | select(.[0][0] == "vulnerabilities"))) | .cve | [.id, .vulnStatus, .configurations]'

  def self.each(year, http)
    url = "#{BASE}-#{year}"
    meta = http.get("#{url}.meta", limit: 16.kilobytes).lines.to_h { |line| line.strip.split(':', 2) }
    size = Integer(meta.fetch('size'))
    Tempfile.create('nvd-json', binmode: true) do |json|
      Tempfile.create('nvd-gzip', binmode: true) do |archive|
        http.download("#{url}.json.gz", archive)
        archive.rewind
        digest = Digest::SHA256.new
        Zlib::GzipReader.wrap(archive) do |gzip|
          while (chunk = gzip.read(64.kilobytes))
            raise IOError, 'NVD feed exceeds its declared size' if json.pos + chunk.bytesize > size
            digest.update(chunk)
            json.write(chunk)
          end
        end
        raise IOError, 'Incomplete NVD feed' unless json.pos == size && digest.hexdigest.casecmp?(meta.fetch('sha256'))
      end
      json.flush
      expected = IO.popen(['jq', '-nr', '--stream', 'first(inputs | select(.[0] == ["totalResults"]) | .[1])', json.path], &:read)
      count = 0
      IO.popen(['jq', '-cn', '--stream', RECORDS, json.path]) do |lines|
        lines.each_line do |line|
          id, status, configurations = JSON.parse(line)
          raise IOError, 'Invalid NVD CVE identifier' unless /\ACVE-\d{4}-\d{4,}\z/.match?(id)
          count += 1
          yield id, configurations || [] unless status == 'Rejected'
        end
      end
      raise IOError, 'Incomplete NVD result set' unless $?.success? && count.positive? && count.to_s == expected.strip
    end
  end
end
