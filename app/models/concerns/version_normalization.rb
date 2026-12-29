module VersionNormalization
  extend ActiveSupport::Concern

  # Ubuntu versions follow Debian ordering, and opam orders versions with the same algorithm.
  SCHEMES = { 'debian' => 'deb', 'ubuntu' => 'deb', 'opam' => 'deb', 'julia' => 'pub', 'hackage' => 'deb', 'cran' => 'intdot', 'alpine' => 'apk' }.freeze

  def version_scheme(ecosystem)
    SCHEMES[ecosystem&.downcase] || ecosystem&.downcase
  end

  def build_version_map(versions, ecosystem = nil)
    scheme = version_scheme(ecosystem)
    versions.filter_map do |original|
      number = ecosystem.to_s.casecmp?('cran') ? original.to_s.tr('-', '.') : original
      cleaned = scheme ? Vers.clean(number, scheme) : Vers.clean(number)
      [original, cleaned] if cleaned
    end.to_h
  end

  def version_satisfies_range?(version, range, ecosystem)
    scheme = version_scheme(ecosystem)
    return false unless scheme
    # OSV's zero includes Go pseudo-versions that sort before v0.0.0.
    return Vers.valid?(version, scheme) if scheme == 'go' && range == '>= 0'
    if ecosystem.casecmp?('julia')
      # Julia orders binary rebuilds (+0, +1) the same way as the Pub comparator.
      return false unless Vers.valid?(version, scheme)
      return range.split('||').any? do |interval|
        interval.split(',').all? do |bound|
          bound.strip == '>= 0' || Vers::Constraint.parse(bound.strip).satisfies?(version, scheme: scheme)
        end
      end
    end
    # On dotted integers Debian ordering compares each component, including trailing zeros.
    return false if ecosystem.casecmp?('hackage') && !version.match?(/\A\d+(?:\.\d+)*\z/)
    if ecosystem.casecmp?('cran')
      version = version.tr('-', '.')
      return false unless Vers.valid?(version, scheme)
      range = range.tr('-', '.')
    end
    range = range.tr(',', ' ') if scheme == 'npm'
    Vers.satisfies?(version, range, scheme, include_prerelease: true)
  rescue ArgumentError
    false
  end
end
