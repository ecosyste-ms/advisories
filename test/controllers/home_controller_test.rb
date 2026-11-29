require 'test_helper'

class HomeControllerTest < ActionDispatch::IntegrationTest
  test 'renders home page' do
    get '/'
    assert_response :success
    assert_template 'home/index'
    assert_equal "max-age=3600, public, stale-while-revalidate=3600", response.headers["Cache-Control"]
  end

  test 'assigns recent advisories' do
    dated = FactoryBot.create(:advisory)
    undated = FactoryBot.create(:advisory, published_at: nil)
    get '/'
    assert_select ".listing__title a[href=?]", advisory_path(dated)
    assert_select ".listing__title a[href=?]", advisory_path(undated), count: 0
    assert_equal 4, assigns(:recent_advisories).limit_value
  end
end
