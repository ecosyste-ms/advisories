module ApplicationHelper
  include Pagy::Frontend

  MARKDOWN_RENDERER = Commonmarker.new(
    options: {
      extension: { table: true, autolink: true, strikethrough: true, tasklist: true, shortcodes: true, header_ids: "" },
      render: { hardbreaks: true, github_pre_lang: true, escaped_char_spans: true }
    },
    plugins: { syntax_highlighter: { theme: "base16-ocean.dark" } }
  )

  def advisory_listing_url(format: nil)
    filters = request.query_parameters.except('format', 'page')
    filters = filters.except('before', 'after', 'tab') if action_name == 'package'
    url_for(request.path_parameters.merge(format: format, only_path: false, params: filters))
  end

  def advisory_feed_title
    ["Security advisories", @ecosystem, @package_name].compact.join(" / ")
  end

  def epss_percent(fraction)
    number_to_percentage(fraction * 100, precision: fraction < 0.0001 ? 3 : 2, strip_insignificant_zeros: true)
  end

  def severity_class(severity)
    case severity&.downcase
    when 'low'
      'bg-success'
    when 'moderate'
      'text-bg-warning'
    when 'high'
      'bg-danger'
    when 'critical'
      'bg-dark'
    else
      'text-bg-info'
    end
  end

  def render_markdown(str, reserved_ids:)
    html = MARKDOWN_RENDERER.to_html(str || '')
    conflicts = reserved_ids.select { |id| html.include?(%(id="#{id}")) }
    return html if conflicts.empty?

    fragment = Nokogiri::HTML5.fragment(html, max_tree_depth: -1)
    conflicts.each do |id|
      heading = fragment.at_css(%([id="#{id}"]))
      next unless heading

      # Commonmarker omits colons from generated heading IDs.
      heading['id'] = "description:#{id}"
      fragment.css(%(a[href="##{id}"])).each { |link| link['href'] = "##{heading['id']}" }
    end
    fragment.to_html
  end

  def meta_title
    [@meta_title, 'Ecosyste.ms: Advisories'].compact.join(' | ')
  end

  def meta_description
    @meta_description || app_description
  end

  def app_name
    "Advisories"
  end

  def app_description
    'An open API service providing security vulnerability metadata for many open source software ecosystems.'
  end

  def bootstrap_icon(symbol, options = {})
    return "" if symbol.nil?
    icon = BootstrapIcons::BootstrapIcon.new(symbol, options)
    content_tag(:svg, icon.path.html_safe, icon.options)
  end
end
