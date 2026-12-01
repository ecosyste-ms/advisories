require 'test_helper'
require 'rake'
require_relative '../../../support/nvd_feed_stub'
require 'open3'

class Api::V1::RepologyRepositoryLinksTest < ActionDispatch::IntegrationTest
  include NvdFeedStub
  PRODUCT = 'cpe:2.3:a:postgresql:postgresql'
  URL = 'https://github.com/example/postgres'
  MIRROR = 'https://gitlab.com/example/postgres'
  CVE = 'CVE-2024-10979'

  setup do
    load Rails.root.join('lib/tasks/cpe_mappings.rake') unless Rake::Task.task_defined?('cpe_mappings:generate_repositories')
    load Rails.root.join('lib/tasks/nvd.rake') unless Rake::Task.task_defined?('nvd:sync_repository_links')
    @dir = Pathname.new(Dir.mktmpdir)
    @path = @dir.join('repositories.json')
    CpeMapping::Repology.stubs(:path).returns(@path)
    @task = Rake::Task['cpe_mappings:generate_repositories']
    %w[postgresql ambiguous restricted projects homepage].each do |name|
      CpeMapping.create!(product_cpe: "cpe:2.3:a:postgresql:#{name}",
        purls: %w[pkg:github/example/postgres/ pkg:gitlab/example/postgres])
    end
    CpeMapping.create!(product_cpe: CpeMapping::Repology::EXCLUDED.first, purls: %w[pkg:github/example/postgres])
  end

  teardown do
    FileUtils.remove_entry(@dir) if @dir
  end

  def copy(table, columns, rows)
    encoder = PG::TextEncoder::CopyRow.new
    "COPY repology.#{table} (#{columns.join(', ')}) FROM stdin;\n" +
      rows.map { |row| encoder.encode(row) }.join + "\\.\n"
  end

  def dump
    links = copy('links', %w[id url], [[1, 'https://github.com/Example/Postgres.git'], [2, MIRROR]])
    packages = copy('packages', %w[effname links], [
      ['postgresql', '[[2,1],[7,2]]'], ['ambiguous', '[[2,1],[2,2]]'],
      ['projects', '[[2,1]]'], ['restricted', '[[2,1]]'], ['homepage', '[[0,1]]'], ['tinyxml', '[[2,1]]']
    ])
    columns = %w[effname cpe_vendor cpe_product] + CpeMapping::Repology::RESTRICTIONS
    rows = %w[postgresql ambiguous projects restricted homepage].map do |name|
      [name, 'postgresql', name, nil, nil, nil, name == 'restricted' ? 'android' : nil, nil, nil]
    end
    rows << ['tinyxml', 'tinyxml_project', 'tinyxml', *Array.new(6)]
    manual = copy('manual_cpes', columns, [['another-project', 'postgresql', 'projects', *Array.new(6, '*')]])
    links + packages + manual + copy('project_cpe', columns, rows) + "-- PostgreSQL database dump complete\n"
  end

  def generate(sql)
    compressed, status = Open3.capture2('zstd', '-qc', stdin_data: sql, binmode: true)
    assert status.success?
    file = @dir.join('repology.sql.zst')
    file.binwrite(compressed)
    @task.execute(dump: file.to_s)
  end

  test 'the generated intersection supplies the upstream URL to the daily NVD sync' do
    assert_output("Generated 1 repository mappings\n") { generate(dump) }
    assert_equal({ PRODUCT => { 'project' => 'postgresql', 'repository_url' => URL } }, JSON.parse(@path.read))
    advisory = create(:advisory, uuid: CVE)
    config = { nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "#{PRODUCT}:*:*:*:*:*:*:*:*" }] }] }
    stub_feed([{ cve: { id: CVE, configurations: [config] } }])
    assert_output("Synced 1 NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
    get lookup_api_v1_advisories_url, params: { repository_url: URL }, as: :json
    assert_response :success
    assert_equal [advisory.uuid], response.parsed_body.pluck('uuid')

    @path.write('{}')
    assert_output("Synced 0 NVD repository links\n") { Rake::Task['nvd:sync_repository_links'].execute }
    assert_empty advisory.nvd_repository_links
  end

  test 'an incomplete Repology dump preserves the generated file' do
    @path.write('previous mapping')
    assert_raises(IOError) { generate(dump.lines[0...-1].join) }
    assert_equal 'previous mapping', @path.read
  end
end
