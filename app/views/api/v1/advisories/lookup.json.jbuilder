json.partial! 'api/v1/advisories/advisory', collection: @advisories, as: :advisory, cached: ->(advisory) { [advisory, advisory.all_affected_repository_urls, advisory.cve_data] }
