json.extract! advisory, :uuid, :url, :title, :description, :origin, :severity, :published_at, :withdrawn_at, :classification, :cvss_score, :cvss_vector, :references, :source_kind, :identifiers, :repository_url, :blast_radius, :created_at, :updated_at
json.merge! advisory.cve_fields
json.api_url api_v1_advisory_url(advisory)
json.html_url advisory_url(advisory)
json.affected_repository_urls advisory.all_affected_repository_urls
json.git_ranges advisory.osv_git_ranges if advisory.osv_git_ranges.present?

json.packages advisory.packages do |package|
  json.partial! 'package', package: package
end

json.related_packages_url related_packages_api_v1_advisory_url(advisory)

json.related_advisories advisory.cached_related_advisories do |related|
  json.uuid related['uuid']
  json.source_kind related['source_kind']
  json.url related['url']
end
