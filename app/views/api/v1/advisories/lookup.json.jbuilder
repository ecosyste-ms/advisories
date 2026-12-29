json.partial! 'api/v1/advisories/advisory', collection: @advisories, as: :advisory, cached: ->(advisory) {
  key = [advisory, advisory.all_affected_repository_urls, advisory.cve_data]
  key << :git_ranges if advisory.osv_git_ranges.present?
  key << :osv_affected if advisory.osv_affected_details?
  key
}
