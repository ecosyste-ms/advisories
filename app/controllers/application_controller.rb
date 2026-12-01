class ApplicationController < ActionController::Base
  skip_forgery_protection
  before_action { request.session_options[:skip] = true }
  include Pagy::Backend

  # Listing pages show this many rows of each facet.
  FACET_LIMIT = 200

  def default_url_options(options = {})
    Rails.env.production? ? { :protocol => "https" }.merge(options) : options
  end

  # String#hash is seeded per process, so it cannot key a shared cache.
  def scope_cache_key(prefix, scope)
    "#{prefix}_#{Digest::SHA256.hexdigest(scope.to_sql)}"
  end
end
