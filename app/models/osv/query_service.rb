module Osv
  class QueryService
    ECOSYSTEM_MAPPING = VulnerabilityTransformer::ECOSYSTEM_MAPPING.invert.freeze
    PAGE_SIZE = 100

    attr_reader :params

    def initialize(params)
      @params = params
    end

    def find_vulnerabilities
      scope = build_scope
      paginate(scope)
    end

    def build_scope
      scope = Advisory.all

      if params[:purl].present?
        return find_by_purl(params[:purl])
      end

      if params[:package].present?
        scope = find_by_package(params[:package], scope)
      end

      scope.order(updated_at: :desc)
    end

    def find_by_purl(purl_string)
      parsed = PurlParser.parse(purl_string)
      return Advisory.none unless parsed

      # Check if version is also in query params - that's an error
      if params.dig(:package, :version).present?
        raise ArgumentError, "version cannot be specified in both purl and package parameters"
      end

      package_matches(Advisory.all, parsed[:ecosystem], parsed[:package_name], parsed[:version] || params[:version], parsed[:uuid])
        .order(updated_at: :desc)
    end

    def find_by_package(package_params, scope)
      ecosystem = package_params[:ecosystem]
      name = package_params[:name]

      return scope if ecosystem.blank? && name.blank?

      if ecosystem.present? && name.present?
        return package_matches(scope, normalize_ecosystem(ecosystem), name, package_params[:version] || params[:version])
      end

      if ecosystem.present?
        internal_ecosystem = normalize_ecosystem(ecosystem)
        scope = scope.ecosystem(internal_ecosystem)
      end

      scope = scope.package_name(name) if name.present?

      scope
    end

    def package_matches(scope, ecosystem, name, version, uuid = nil)
      matches = scope.for_package(ecosystem, name)
      return matches if version.blank?
      raise ArgumentError, "version must be a string" unless version.is_a?(String)
      return scope.affecting_version(ecosystem, name, version) if %w[go ghc].include?(ecosystem)

      candidates = matches.where("jsonb_path_exists(packages, '$[*].osv_versions')")
      candidates = candidates.or(matches.where("uuid LIKE 'RUSTSEC-%'")) if ecosystem == 'cargo'
      candidates = candidates.or(matches.where("uuid LIKE 'PYSEC-%'")) if ecosystem == 'pypi'
      excluded = []
      candidates.select(:id, :packages).find_each do |advisory|
        excluded << advisory.id unless advisory.affects_version?(ecosystem, name, version, package_uuid: uuid)
      end
      matches.where.not(id: excluded)
    end

    def normalize_ecosystem(ecosystem)
      ECOSYSTEM_MAPPING[ecosystem] || ecosystem.downcase
    end

    def paginate(scope)
      page_token = params[:page_token]
      offset = decode_page_token(page_token)

      results = scope.offset(offset).limit(PAGE_SIZE + 1).to_a

      next_page_token = nil
      if results.size > PAGE_SIZE
        results.pop
        next_page_token = encode_page_token(offset + PAGE_SIZE)
      end

      {
        advisories: results,
        next_page_token: next_page_token
      }
    end

    def encode_page_token(offset)
      return nil if offset <= 0
      Base64.urlsafe_encode64(offset.to_s, padding: false)
    end

    def decode_page_token(token)
      return 0 if token.blank?
      Base64.urlsafe_decode64(token).to_i
    rescue ArgumentError
      0
    end

    def self.find_by_id(id)
      advisory = Advisory.find_by(uuid: id)
      return advisory unless id.start_with?('CVE-')
      return advisory if advisory && !(advisory.source_kind == 'osv' && advisory.packages.empty?)

      matches = Advisory.where("identifiers @> ARRAY[?]::varchar[]", id)
      return matches.first unless advisory

      matches.order(Arel.sql("CASE WHEN jsonb_array_length(packages) > 0 THEN 0 ELSE 1 END"), :id).first || advisory
    end
  end
end
