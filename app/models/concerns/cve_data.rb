module CveData
  extend ActiveSupport::Concern

  def cve_ids
    [uuid, *identifiers].grep(/\ACVE-\d{4}-\d{4,}\z/i).map(&:upcase).uniq
  end

  class_methods do
    def order_by_cve_scores(orders, listing: false)
      score_columns = { 'epss_percentage' => 'probability', 'epss_percentile' => 'percentile' }
      scope = all
      scope = joins(<<~SQL) if orders.keys.intersect?(score_columns.keys)
        LEFT JOIN epss_scores ON epss_scores.cve = (
          SELECT min(upper(identifier))
          FROM unnest(array_prepend(advisories.uuid, advisories.identifiers)) AS identifier
          WHERE identifier ~* '^CVE-[0-9]{4}-[0-9]{4,}$'
          HAVING count(DISTINCT upper(identifier)) = 1
        )
      SQL
      orders.each do |column, direction|
        score = score_columns[column]
        field = score ? Arel.sql("COALESCE(epss_scores.#{score}, advisories.#{column})") : arel_table[column]
        ordering = direction == 'asc' ? field.asc : field.desc
        ordering = ordering.nulls_last if listing && (score || column == 'published_at')
        scope = scope.order(ordering)
      end
      scope
    end

    def preload_cve_data(advisories)
      ids = advisories.flat_map(&:cve_ids).uniq
      data = {}
      CisaKev.where(cve: ids).each do |entry|
        data[entry.cve] = { kev: entry.attributes.except('cve', 'released_at') }
      end
      EpssScore.where(cve: ids).each do |score|
        (data[score.cve] ||= {})[:epss] = score.attributes.except('cve')
      end
      advisories.each { |advisory| advisory.cve_data = data.slice(*advisory.cve_ids) }
    end
  end

  attr_writer :cve_data

  def cve_data
    self.class.preload_cve_data([self]) unless @cve_data
    @cve_data
  end

  def cve_fields
    # The source's scalar score may cover several CVEs. Never substitute one of them.
    ids = cve_ids
    score = cve_data.dig(ids.first, :epss) if ids.one?
    fields = { epss_percentage: score ? score['probability'] : epss_percentage,
      epss_percentile: score ? score['percentile'] : epss_percentile }
    fields[:cve_data] = cve_data if cve_data.any?
    fields
  end
end
