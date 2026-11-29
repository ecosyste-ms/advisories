module ZipFixture
  # An uncompressed zip archive, which is all the reader needs.
  def zip(files)
    local = ''.b
    central = ''.b
    files.each do |name, body|
      sizes = [Zlib.crc32(body), body.bytesize, body.bytesize, name.bytesize, 0]
      central << [0x02014b50, 20, 20, 0, 0, 0, 0x21, *sizes, 0, 0, 0, 0, local.bytesize].pack('VvvvvvvVVVvvvvvVV') << name
      local << [0x04034b50, 20, 0, 0, 0, 0x21, *sizes].pack('VvvvvvVVVvv') << name << body
    end
    local + central + [0x06054b50, 0, 0, files.size, files.size, central.bytesize, local.bytesize, 0].pack('VvvvvVVv')
  end
end
