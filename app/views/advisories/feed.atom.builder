xml.instruct!
xml.feed(xmlns: "http://www.w3.org/2005/Atom") do
  feed_url = advisory_listing_url(format: :atom)
  xml.id feed_url
  xml.title advisory_feed_title
  xml.updated (@advisories.map(&:updated_at).max || Time.at(0)).utc.iso8601
  xml.author { xml.name "ecosyste.ms" }
  xml.link rel: "self", href: feed_url, type: "application/atom+xml"
  xml.link rel: "alternate", href: advisory_listing_url, type: "text/html"

  @advisories.each do |advisory|
    url = advisory_url(advisory, format: nil)
    xml.entry do
      xml.id url
      xml.title advisory.title.presence || advisory.uuid
      xml.link href: url
      xml.updated advisory.updated_at.utc.iso8601
      xml.published advisory.published_at.utc.iso8601 if advisory.published_at
      xml.summary advisory.description if advisory.description.present?
    end
  end
end
