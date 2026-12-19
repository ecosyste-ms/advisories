require 'test_helper'
require 'rake'

class Api::V1::CondaPypiLookupTest < ActionDispatch::IntegrationTest
  setup do
    load Rails.root.join('lib/tasks/conda_pypi_mappings.rake') unless Rake::Task.task_defined?('conda_pypi_mappings:sync')
    PatchIndex::Http.any_instance.stubs(:sleep)
    @task = Rake::Task['conda_pypi_mappings:sync']
    @row = { conda_name: 'pytorch', conda_filename: 'pytorch-1.10.0-py3.6_cpu_0.tar.bz2',
      pypi_name: 'torch', pypi_version: '1.10.0' }
    @vuln = create(:advisory, packages: [{ ecosystem: 'pypi', package_name: 'Torch', versions: [{ vulnerable_version_range: '< 2' }] }])
  end

  def feed(channel, rows, total: rows.size)
    url = "#{CondaPypiMapping::Importer::BASE}/#{channel}"
    stub_request(:get, "#{url}/metadata.json").to_return(body: { channel: channel, format_version: '1.0', generated_at: '2026-11-30T16:00:00Z', total_relations: total }.to_json)
    data = rows.map { |row| row.merge(channel: channel).to_json }.join("\n")
    stub_request(:get, "#{url}/relations.jsonl.gz").with(query: { generated_at: '2026-11-30T16:00:00Z' }).to_return(body: ActiveSupport::Gzip.compress(data))
  end

  def lookup(value)
    get lookup_api_v1_advisories_url, params: { purl: value }, as: :json
    assert_response :success
    response.parsed_body.pluck('uuid')
  end

  test 'the sync tracks packages as active PyPI advisories appear and are withdrawn' do
    bundled = @row.merge(pypi_name: 'Vendor.Lib')
    CondaPypiMapping::CHANNELS.each { |channel| feed(channel, [@row, bundled]) }
    @vuln.update!(packages: @vuln.packages + [{ ecosystem: 'npm', package_name: 'vendor-lib' }])
    purl = 'pkg:conda/pytorch@1.10.0?channel=pytorch'

    assert_output("Synced 3 Conda to PyPI mappings\n") { @task.execute }
    assert_equal ['torch'], CondaPypiMapping.distinct.pluck(:pypi_name)
    advisory = create(:advisory, packages: [{ ecosystem: 'pypi', package_name: 'Vendor_Lib',
      versions: [{ vulnerable_version_range: '< 2' }] }])
    assert_output("Synced 6 Conda to PyPI mappings\n") { @task.execute }
    assert_equal [@vuln.uuid, advisory.uuid].sort, lookup(purl).sort
    @vuln.update_column(:withdrawn_at, Time.current)
    assert_output("Synced 3 Conda to PyPI mappings\n") { @task.execute }
    assert_equal ['vendor-lib'], CondaPypiMapping.distinct.pluck(:pypi_name)
    assert_equal [advisory.uuid], lookup(purl)
    advisory.update_column(:withdrawn_at, Time.current)
    assert_output("Synced 0 Conda to PyPI mappings\n") { @task.execute }
    assert_empty lookup(purl)
  end

  test 'lookup coverage distinguishes a mapped Conda release from an unknown one' do
    CondaPypiMapping.create!(channel: 'pytorch', name: 'pytorch', version: '1.10.0', pypi_name: 'torch', pypi_version: '2.1')

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:conda/pytorch@1.10.0?channel=pytorch' }, as: :json
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'evaluated', response.headers['X-Lookup-Coverage']

    get lookup_api_v1_advisories_url, params: { purl: 'pkg:conda/unknown@1.0?channel=pytorch' }, as: :json
    assert_response :success
    assert_empty response.parsed_body
    assert_equal 'none', response.headers['X-Lookup-Coverage']
  end

  test 'release mappings collapse repeated builds and retain build differences' do
    second = @row.merge(conda_filename: 'pytorch-1.10.0-cpu_2.conda')
    unrelated = @row.merge(conda_filename: 'pytorch-1.10.0-cpu_3.conda', pypi_name: 'other')
    CondaPypiMapping::CHANNELS.each { |channel| feed(channel, [@row, second]) }
    feed('pytorch', [@row, second, unrelated])
    assert_output("Synced 3 Conda to PyPI mappings\n") { @task.execute }
    assert_nil CondaPypiMapping.find_by!(channel: 'conda-forge').builds
    assert_equal %w[cpu_2 py3.6_cpu_0], CondaPypiMapping.find_by!(channel: 'pytorch').builds
    assert_empty lookup('pkg:conda/pytorch@1.10.0?channel=pytorch&build=cpu_3')
    assert_equal [@vuln.uuid], lookup('pkg:conda/pytorch@1.10.0?channel=pytorch&build=cpu_2')
  end

  test 'Conda PURLs match the Python distributions and releases inside the requested build' do
    bundled = @row.merge(conda_name: 'vendor-lib', pypi_name: 'vendor-lib', pypi_version: '0.5')
    other = create(:advisory, packages: [{ ecosystem: 'pypi', package_name: 'Vendor_Lib', versions: [{ vulnerable_version_range: '< 1' }] }])
    create(:advisory, packages: [{ ecosystem: 'pypi', package_name: 'pytorch', versions: [{ vulnerable_version_range: '< 2' }] }])
    fixed = @row.merge(conda_filename: 'pytorch-1.10.0-py3.6_cpu_1.conda', pypi_version: '2.1')
    feed('pytorch', [@row, bundled, fixed])
    feed('conda-forge', [fixed])
    feed('bioconda', [fixed])
    2.times { assert_output("Synced 5 Conda to PyPI mappings\n") { @task.execute } }
    purl = 'pkg:conda/pytorch@1.10.0?channel=pytorch'
    assert_equal [@vuln.uuid, other.uuid].sort, lookup(purl + '&build=py3.6_cpu_0').sort
    assert_empty lookup(purl + '&build=py3.6_cpu_1')
    assert_empty lookup('pkg:conda/pytorch@1.10.0?channel=conda-forge')
    assert_equal [@vuln.uuid, other.uuid].sort, lookup('pkg:conda/pytorch?channel=pytorch').sort
    get lookup_api_v1_advisories_url, params: { purl: purl + '&subdir=linux-64' }, as: :json
    assert_response :bad_request
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:conda/pytorch@1.10.0' }, as: :json
    assert_response :bad_request
    get lookup_api_v1_advisories_url, params: { purl: 'pkg:conda/pytorch@1.10.0?channel=main' }, as: :json
    assert_response :bad_request
    feed('pytorch', [fixed], total: 3)
    assert_raises(IOError) { @task.execute }
    assert_includes lookup(purl), @vuln.uuid
    feed('pytorch', [fixed])
    assert_output("Synced 3 Conda to PyPI mappings\n") { @task.execute }
    assert_empty lookup(purl)
  end
end
