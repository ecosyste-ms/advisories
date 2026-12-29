require 'zlib'

class EpssScore < ApplicationRecord
  URL = 'https://epss.cyentia.com/epss_scores-current.csv.gz'.freeze

  def self.sync(http: PatchIndex::Http.new)
    file = StringIO.new(http.get(URL, limit: 32.megabytes))
    Zlib::GzipReader.wrap(file) do |gzip|
      timestamp = gzip.readline.chomp.split(',').find { |field| field.start_with?('score_date:') }
      raise IOError, 'Missing EPSS score date' unless timestamp
      date = Time.iso8601(timestamp.delete_prefix('score_date:')).to_date
      raise IOError, 'Unexpected EPSS columns' unless gzip.readline.chomp == 'cve,epss,percentile'

      replace_scores(gzip, date)
    end
  end

  def self.replace_scores(gzip, date)
    connection_pool.with_connection do |db|
      transaction(requires_new: true) do
        db.execute('LOCK TABLE epss_scores IN SHARE ROW EXCLUSIVE MODE')
        next 0 if (current = pick(:score_date)) && current >= date

        previous = delete_all
        pg = db.raw_connection
        count = 0
        pg.copy_data('COPY epss_scores (cve, probability, percentile, score_date) FROM STDIN', PG::TextEncoder::CopyRow.new) do
          gzip.each_line do |line|
            cve, probability, percentile, extra = line.chomp.split(',', -1)
            raise IOError, 'Invalid EPSS row' if extra || !/\ACVE-\d{4}-\d{4,}\z/.match?(cve)
            probability = Float(probability)
            percentile = Float(percentile)
            raise IOError, 'Invalid EPSS score' unless probability.between?(0, 1) && percentile.between?(0, 1)
            pg.put_copy_data([cve, probability, percentile, date.iso8601])
            count += 1
          end
        end
        raise IOError, 'Incomplete EPSS feed' if count.zero? || count < previous * 0.95
        count
      end
    end
  end
end
