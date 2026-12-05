require 'test_helper'

class PatchIndex::DocumentTest < ActiveSupport::TestCase
  test 'headers are read from the preamble and advisory references name the field they came from' do
    bytes = "Description: Fix overflow\n in parser\nOrigin: upstream, https://github.com/example/project/commit/abc\n" \
      "Bug: https://example.org/ghsa-2345-6789-cfgh\n\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-CVE-2020-0001\n+b\n"
    document = PatchIndex::Document.new(bytes)

    assert_equal "Fix overflow\nin parser", document.headers['Description']
    entry = document.entry(name: 'CVE-2024-0001.patch', position: 1, source_url: 'https://example.org/a',
      declaration: { 'changelog' => ['Mentions cve-2024-0003 in passing'] })
    assert_equal({ 'GHSA-2345-6789-cfgh' => ['header.Bug'], 'CVE-2024-0001' => ['name'], 'CVE-2024-0003' => ['changelog'] },
      entry.dig(:declaration, 'advisory_evidence'))
    assert_equal Digest::SHA256.hexdigest(bytes), entry[:sha256]
  end

  test 'an advisory at the start of a continuation line or inside a structured declaration is found' do
    document = PatchIndex::Document.new("Fixes: https://example.org/1\n CVE-2024-0001\n\n--- a/x\n+++ b/x\n")
    entry = document.entry(name: 'fix.patch', position: 1, source_url: 'https://example.org/a',
      declaration: { 'resolves' => [{ 'type' => 'security', 'id' => 'CVE-2024-0002' }] })
    assert_equal({ 'CVE-2024-0001' => ['header.Fixes'], 'CVE-2024-0002' => ['resolves'] }, entry.dig(:declaration, 'advisory_evidence'))
  end

  test 'a download stops at its byte limit and a redirect body is not kept' do
    http = PatchIndex::Http.new(interval: 0)
    stub_request(:get, 'https://example.org/a').to_return(status: 302, body: 'moved elsewhere', headers: { 'Location' => 'https://example.org/b' })
    stub_request(:get, 'https://example.org/b').to_return(body: 'patch')
    assert_equal 'patch', http.get('https://example.org/a', limit: 5)
    error = assert_raises(PatchIndex::Http::Error) { http.get('https://example.org/b', limit: 4) }
    assert_match(/exceeds 4 bytes/, error.message)
  end

  test 'a git commit patch supplies its commit and subject, and binary bytes do not break parsing' do
    document = PatchIndex::Document.new("From #{'a' * 40} Mon Sep 17 00:00:00 2001\nSubject: [PATCH] Fix \xFF thing\n\n---\n".b)
    assert_equal 'a' * 40, document.headers['commit']
    assert_equal "[PATCH] Fix � thing", document.headers['Subject']
  end

  test 'a SHA-256 git format-patch keeps its commit and its subject counts as advisory evidence' do
    id = 'b' * 64
    document = PatchIndex::Document.new("From #{id} Mon Sep 17 00:00:00 2001\nFrom: A <a@example.org>\n" \
      "Subject: [PATCH] Fix CVE-2024-0001 overflow\n\n---\n f | 1 +\n")
    assert_equal id, document.headers['commit']
    assert_equal '[PATCH] Fix CVE-2024-0001 overflow', document.headers['Subject']
    entry = document.entry(name: 'fix.patch', position: 1, source_url: 'https://example.org/a')
    assert_equal({ 'CVE-2024-0001' => ['header.Subject'] }, entry.dig(:declaration, 'advisory_evidence'))
  end

  test 'git show output from SHA-1 and SHA-256 repositories keeps the full commit and subject' do
    ['c' * 40, 'c' * 64].each do |id|
      document = PatchIndex::Document.new("commit #{id}\nAuthor: A <a@example.org>\nDate:   Mon Jan 1 00:00:00 2024 +0000\n\n" \
        "    Fix CVE-2024-0001 overflow\n\ndiff --git a/f b/f\n")
      assert_equal id, document.headers['commit']
      assert_equal 'Fix CVE-2024-0001 overflow', document.headers['Subject']
    end
  end

  test 'an abbreviated or overlong commit ID is not taken as the commit' do
    [7, 39, 41, 63, 65].each do |length|
      document = PatchIndex::Document.new("commit #{'d' * length}\nAuthor: A <a@example.org>\n\n    Fix thing\n\ndiff --git a/f b/f\n")
      assert_nil document.headers['commit'], "#{length} digits"
      assert_nil document.headers['Subject'], "#{length} digits"
    end
  end

  test 'changelog bullets count only for the newest entry and when they name one patch' do
    text = "example (1-2) unstable; urgency=medium\n\n  * Add a.patch to fix CVE-2024-0001.\n  * Refresh a.patch and b.patch.\n" \
      "  * Drop ba.patch\n\n -- M <m@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n\nexample (1-1) unstable; urgency=medium\n\n  * Add b.patch\n"
    assert_equal({ 'a.patch' => ['Add a.patch to fix CVE-2024-0001.'] }, PatchIndex::Changelog.items(text, 'example', '1-2', %w[a.patch b.patch]))
    assert_empty PatchIndex::Changelog.items(text, 'example', '1-3', %w[a.patch])
  end

  test 'changelog bullets can name a patch by its packaging path' do
    text = "example (1-2) unstable; urgency=medium\n\n  * debian/patches/a.patch: Fix CVE-2024-0001.\n  * d/p/b.patch: new.\n" \
      "  * other/c.patch: unrelated.\n\n -- M <m@example.org>  Mon, 01 Jan 2024 00:00:00 +0000\n"
    assert_equal %w[a.patch b.patch], PatchIndex::Changelog.items(text, 'example', '1-2', %w[a.patch b.patch c.patch]).keys
  end

  test 'opening a missing archive frees the reader' do
    PatchIndex::ArchiveReader::Native.expects(:archive_read_free).once
    assert_raises(IOError) { PatchIndex::ArchiveReader.open('/nonexistent/archive.tar') { flunk } }
  end

  test 'repository URLs normalise to one form and unsupported hosts or nested groups are ignored' do
    repository = PatchIndex::Repository
    assert_equal 'https://github.com/rack/rack', repository.normalize('git://github.com/Rack/rack.git')
    assert_equal 'https://github.com/curl/curl', repository.normalize('https://github.com/curl/curl/archive/refs/tags/v1.tar.gz')
    assert_equal 'https://gitlab.com/group/project', repository.normalize('https://gitlab.com/group/project/-/tree/main')
    assert_nil repository.normalize('https://gitlab.com/group/sub/project')
    assert_nil repository.normalize('https://rack.github.io/')
    assert_equal ['debian/copyright:Source', 'https://github.com/example/project'],
      repository.debian('https://example.org', 'debian/upstream/metadata' => "Repository: https://example.org/git\n",
        'debian/copyright' => "Format: x\nSource: https://github.com/example/project\n\nFiles: *\nSource: https://github.com/other/thing\n")
    assert_equal ['debian/upstream/metadata:Repository', 'https://github.com/example/project'],
      repository.debian(nil, 'debian/upstream/metadata' => %(Repository: "https://github.com/example/project.git"\n))
    assert_equal '2.3.4', PatchIndex::Apt.upstream_version('1:2.3.4+dfsg1-2ubuntu1')
    assert_equal '0.1.4', PatchIndex::Apt.upstream_version('0.2.0+really0.1.4-4')
  end

  test 'a redirect to plain HTTP is refused' do
    stub_request(:get, 'https://example.org/a').to_return(status: 302, headers: { 'Location' => 'http://example.org/a' })
    assert_raises(PatchIndex::Http::Error) { PatchIndex::Http.new(interval: 0).get('https://example.org/a') }
    assert_raises(PatchIndex::Http::Error) { PatchIndex::Http.new(interval: 0).get('http://example.org/a') }
  end
end
