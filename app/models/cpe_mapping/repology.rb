require 'tempfile'

class CpeMapping::Repology
  TABLES = %w[links packages project_cpe manual_cpes].freeze
  RESTRICTIONS = %w[cpe_edition cpe_lang cpe_sw_edition cpe_target_sw cpe_target_hw cpe_other].freeze
  UPSTREAM_REPOSITORY = 2
  # TinyXML-2 is a rewrite in its own repository, which Repology lists for both products.
  EXCLUDED = %w[cpe:2.3:a:tinyxml_project:tinyxml].freeze

  def self.path
    Rails.root.join('config/repology_repositories.json')
  end

  def self.repository_urls(purls)
    purls.filter_map { |purl| CpeMapping.repository_from_purl(purl.delete_suffix('/')) }.to_set
  end

  def self.generated
    file = path
    stamp = [file.to_s, file.mtime, file.size]
    @generated = [stamp, JSON.parse(file.read)] unless @generated&.first == stamp
    @generated.last
  end

  def self.confirmed_repositories(generated = self.generated)
    CpeMapping.where(product_cpe: generated.keys).pluck(:product_cpe, :purls).filter_map do |product, purls|
      url = generated.fetch(product).fetch('repository_url')
      [product, url] if repository_urls(purls).include?(url)
    end.to_h
  end

  def self.generate(dump)
    candidates = IO.popen(['zstd', '-dc', '--', dump.to_s]) { |io| new.read(io) }
    raise IOError, 'Could not decompress Repology dump' unless $?.success?
    raise IOError, 'No matching Repology repositories' if candidates.empty?

    Tempfile.create('repology', path.dirname) do |file|
      file.chmod(0o644)
      file.puts JSON.pretty_generate(candidates)
      file.close
      File.rename(file.path, path)
    end
    candidates.size
  end

  def initialize
    @decoder = PG::TextDecoder::CopyRow.new
    @products = {}
    @repositories = {}
    CpeMapping.where("product_cpe LIKE 'cpe:2.3:a:%'").pluck(:product_cpe, :purls).each do |product, purls|
      pair = product.delete_prefix('cpe:2.3:a:').scan(CpeMapping::LITERAL).map { |s| s.gsub(/\\(.)/, '\\1') }
      @products[pair] = product
      @repositories[product] = self.class.repository_urls(purls)
    end
    @candidate_urls = @repositories.values.reduce(Set.new, &:merge)
    @urls = {}
    @upstream_ids = Hash.new { |hash, project| hash[project] = Set.new }
    @projects = Hash.new { |hash, product| hash[product] = {} }
  end

  def read(io)
    table = nil
    columns = {}
    finished = Set.new
    complete = false
    io.each_line do |line|
      if table
        if line == "\\.\n"
          finished << table
          table = nil
        elsif TABLES.include?(table)
          read_row(table, columns, line)
        end
      elsif line.start_with?('COPY ')
        match = /\ACOPY (\S+) \(([^)]+)\) FROM stdin;/.match(line)
        raise IOError, 'Invalid COPY header in Repology dump' unless match
        table = match[1].delete_prefix('repology.') if match[1].start_with?('repology.')
        table ||= :skip
        columns = match[2].split(', ').each_with_index.to_h
      elsif line.start_with?('-- PostgreSQL database dump complete')
        complete = true
      end
    end
    raise IOError, 'Incomplete Repology dump' unless complete && table.nil? && (TABLES - finished.to_a).empty?
    candidates
  end

  def read_row(table, columns, line)
    case table
    when 'links'
      return unless line.match?(%r{(?:github\.com|gitlab\.com|bitbucket\.org)/}i)
      fields = @decoder.decode(line)
      url = fields.fetch(columns.fetch('url')).sub(%r{\A(?:git\+)?(?:https?|git|ssh)://(?:git@)?}i, 'https://')
      url = CpeMapping.repository_key(url)
      @urls[fields.fetch(columns.fetch('id')).to_i] = url if @candidate_urls.include?(url)
    when 'packages'
      return unless line.match?(/\[\s*2\s*,/)
      fields = @decoder.decode(line)
      links = fields.fetch(columns.fetch('links'))
      return unless links
      ids = JSON.parse(links).filter_map { |kind, id| id if kind == UPSTREAM_REPOSITORY }
      @upstream_ids[fields.fetch(columns.fetch('effname'))].merge(ids)
    else
      fields = @decoder.decode(line)
      pair = %w[cpe_vendor cpe_product].map do |key|
        fields.fetch(columns.fetch(key))&.downcase&.gsub(/\\([[:punct:] ])/, '\\1')
      end
      product = @products[pair]
      return unless product
      project = fields.fetch(columns.fetch('effname'))
      @projects[product][project] ||= RESTRICTIONS.all? { |key| [nil, '', '*'].include?(fields.fetch(columns.fetch(key))) }
    end
  end

  def candidates
    @projects.sort.filter_map do |product, projects|
      next unless projects.size == 1 && EXCLUDED.exclude?(product)
      project, unrestricted = projects.first
      next unless unrestricted
      shared = @repositories.fetch(product) & @upstream_ids[project].filter_map { |id| @urls[id] }.to_set
      [product, { project: project, repository_url: shared.first }] if shared.one?
    end.to_h
  end
end
