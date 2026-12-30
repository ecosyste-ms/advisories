class PackageAdvisoryPage
  SIZE = 100
  SORTS = %w[published_at created_at updated_at severity blast_radius cvss_score epss_percentage epss_percentile].freeze

  attr_reader :records, :previous_id, :next_id

  def initialize(scope, ecosystem:, name:, sort: nil, order: nil, before: nil, after: nil)
    column = SORTS.include?(sort) ? sort : 'published_at'
    @backwards = before.present?
    @ascending = (order == 'asc') ^ @backwards
    sorted = Advisory.order_by_cve_scores({ column => 'desc' })
    @field = sorted.order_values.first.expr
    cursor = before.presence || after
    if cursor.present?
      id, value = cursor_values(sorted, cursor)
      scope = scope.where(boundary(value, id))
    end

    ordering = @ascending ? @field.asc : @field.desc
    ordering = @backwards ? ordering.nulls_first : ordering.nulls_last
    scope = scope.merge(sorted).reorder(ordering, id: @ascending ? :asc : :desc).limit(SIZE + 1)
    kernel = %w[ubuntu debian].include?(ecosystem.downcase) && name.match?(/\Alinux(?:-|\z)/i)
    rows = if kernel && column == 'published_at' && order != 'asc' && (!id || value)
      windowed_rows(scope, value)
    else
      scope.to_a
    end

    more = rows.size > SIZE
    @records = rows.first(SIZE)
    @records.reverse! if @backwards
    @previous_id = records.first&.id if @backwards ? more : cursor.present?
    @next_id = records.last&.id if @backwards ? cursor.present? : more
  end

  def cursor_values(sorted, cursor)
    raise ActiveRecord::RecordNotFound unless cursor.to_s.match?(/\A\d{1,19}\z/)

    sorted.where(id: cursor).pick(:id, @field) || raise(ActiveRecord::RecordNotFound)
  end

  def windowed_rows(scope, anchor)
    now = Time.current
    [7.days, 30.days].each do |span|
      if @backwards
        # Once we reach today, leave the upper bound open to include future dates.
        return scope.where(published_at: anchor..).to_a if anchor + span >= now

        window = anchor..(anchor + span)
      else
        window = ((anchor || now) - span)..anchor
      end
      rows = scope.where(published_at: window).to_a
      return rows if rows.size > SIZE
    end
    scope.to_a
  end

  def boundary(value, id)
    comparison = @ascending ? :gt : :lt
    tie = @field.eq(value).and(Advisory.arel_table[:id].public_send(comparison, id))
    if value.nil?
      @backwards ? tie.or(@field.not_eq(nil)) : tie
    else
      beyond = @field.public_send(comparison, value).or(tie)
      @backwards ? beyond : beyond.or(@field.eq(nil))
    end
  end
end
