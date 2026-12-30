json.extract! advisory, :uuid, :url, :title, :description, :origin, :severity, :published_at, :withdrawn_at, :classification, :cvss_score, :cvss_vector, :references, :source_kind, :identifiers, :repository_url, :blast_radius, :created_at, :updated_at
json.merge! advisory.cve_fields
json.api_url api_v1_advisory_url(advisory)
json.html_url advisory_url(advisory)
json.affected_repository_urls advisory.all_affected_repository_urls
json.git_ranges advisory.osv_git_ranges if advisory.osv_git_ranges.present?

@package_purls ||= Hash.new do |cache, key|
  ecosystem, name = key
  cache[key] = PurlParser.generate_purl(ecosystem: ecosystem, package_name: name)
end

json.packages advisory.packages do |package|
  json.ecosystem package['ecosystem']
  json.package_name package['package_name']
  json.informational package['informational'] if package['informational']
  json.osv_affected package['osv_affected'] if package['osv_affected']
  json.versions package['versions']
  json.purl @package_purls[package.values_at('ecosystem', 'package_name')]

  if (statistics = package['statistics'])
    json.statistics do
      json.dependent_packages_count statistics['dependent_packages_count']
      json.dependent_repos_count statistics['dependent_repos_count']
      json.downloads statistics['downloads']
      json.downloads_period statistics['downloads_period']
    end

    json.affected_versions package['affected_versions'] || []
    json.unaffected_versions package['unaffected_versions'] || []
  end
end

json.related_packages_url related_packages_api_v1_advisory_url(advisory)

json.related_advisories advisory.cached_related_advisories do |related|
  json.uuid related['uuid']
  json.source_kind related['source_kind']
  json.url related['url']
end
