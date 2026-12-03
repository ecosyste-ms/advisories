require "test_helper"

class PurlParserTest < ActiveSupport::TestCase
  context ".parse" do
    should "parse npm PURL correctly" do
      purl = "pkg:npm/lodash@4.17.20"
      result = PurlParser.parse(purl)
      
      assert_equal "npm", result[:ecosystem]
      assert_equal "lodash", result[:package_name]
      assert_nil result[:namespace]
      assert_equal "4.17.20", result[:version]
      assert_equal purl, result[:original_purl]
    end

    should "parse npm scoped package PURL correctly" do
      purl = "pkg:npm/%40angular/core@12.0.0"
      result = PurlParser.parse(purl)
      
      assert_equal "npm", result[:ecosystem]
      assert_equal "@angular/core", result[:package_name]
      assert_equal "@angular", result[:namespace]
      assert_equal "12.0.0", result[:version]
      assert_equal purl, result[:original_purl]
    end

    should "parse pypi PURL correctly" do
      purl = "pkg:pypi/django@3.2.0"
      result = PurlParser.parse(purl)
      
      assert_equal "pypi", result[:ecosystem]
      assert_equal "django", result[:package_name]
      assert_equal "3.2.0", result[:version]
    end

    should "parse gem PURL correctly and map to rubygems ecosystem" do
      purl = "pkg:gem/rails@7.0.0"
      result = PurlParser.parse(purl)
      
      assert_equal "rubygems", result[:ecosystem]
      assert_equal "rails", result[:package_name]
      assert_equal "7.0.0", result[:version]
    end

    should "parse golang PURL correctly and map to go ecosystem" do
      purl = "pkg:golang/github.com/gin-gonic/gin@v1.7.0"
      result = PurlParser.parse(purl)
      
      assert_equal "go", result[:ecosystem]
      assert_equal "github.com/gin-gonic/gin", result[:package_name]
      assert_equal "v1.7.0", result[:version]
    end

    should "parse maven PURL correctly" do
      purl = "pkg:maven/org.springframework/spring-core@5.3.0"
      result = PurlParser.parse(purl)
      
      assert_equal "maven", result[:ecosystem]
      assert_equal "org.springframework:spring-core", result[:package_name]
      assert_equal "org.springframework", result[:namespace]
      assert_equal "5.3.0", result[:version]
    end

    should "return nil for unsupported ecosystem" do
      purl = "pkg:unsupported/package@1.0.0"
      result = PurlParser.parse(purl)
      
      assert_nil result
    end

    should "return nil for blank PURL" do
      assert_nil PurlParser.parse("")
      assert_nil PurlParser.parse(nil)
      assert_nil PurlParser.parse("   ")
    end

    should "return nil for invalid PURL format" do
      result = PurlParser.parse("invalid-purl")
      assert_nil result
    end

    should "handle PURL without version" do
      purl = "pkg:npm/lodash"
      result = PurlParser.parse(purl)
      
      assert_equal "npm", result[:ecosystem]
      assert_equal "lodash", result[:package_name]
      assert_nil result[:version]
    end
  end

  context ".map_ecosystem" do
    should "map PURL types to correct ecosystems" do
      assert_equal "npm", PurlParser.map_ecosystem("npm")
      assert_equal "pypi", PurlParser.map_ecosystem("pypi") 
      assert_equal "rubygems", PurlParser.map_ecosystem("gem")
      assert_equal "maven", PurlParser.map_ecosystem("maven")
      assert_equal "nuget", PurlParser.map_ecosystem("nuget")
      assert_equal "go", PurlParser.map_ecosystem("golang")
      assert_equal "go", PurlParser.map_ecosystem("go")
      assert_equal "cargo", PurlParser.map_ecosystem("cargo")
    end

    should "handle case insensitive mapping" do
      assert_equal "npm", PurlParser.map_ecosystem("NPM")
      assert_equal "rubygems", PurlParser.map_ecosystem("GEM")
    end

    should "return nil for unsupported ecosystem" do
      assert_nil PurlParser.map_ecosystem("unsupported")
      assert_nil PurlParser.map_ecosystem(nil)
    end
  end

  context ".generate_purl" do
    should "generate PURL for npm package" do
      purl = PurlParser.generate_purl(ecosystem: "npm", package_name: "lodash")
      assert_equal "pkg:npm/lodash", purl
    end

    should "generate PURL with version for npm package" do
      purl = PurlParser.generate_purl(ecosystem: "npm", package_name: "lodash", version: "4.17.20")
      assert_equal "pkg:npm/lodash@4.17.20", purl
    end

    should "generate PURL for rubygems package" do
      purl = PurlParser.generate_purl(ecosystem: "rubygems", package_name: "rails")
      assert_equal "pkg:gem/rails", purl
    end

    should "generate PURL for pypi package" do
      purl = PurlParser.generate_purl(ecosystem: "pypi", package_name: "django")
      assert_equal "pkg:pypi/django", purl
    end

    should "generate PURL with namespace for maven package" do
      purl = PurlParser.generate_purl(
        ecosystem: "maven", 
        package_name: "spring-core", 
        namespace: "org.springframework"
      )
      assert_equal "pkg:maven/org.springframework/spring-core", purl
    end

    should "join a maven namespace with a colon whatever the ecosystem case" do
      purl = PurlParser.generate_purl(ecosystem: "MAVEN", package_name: "spring-core", namespace: "org.springframework")
      assert_equal "pkg:maven/org.springframework/spring-core", purl
    end

    should "return nil for unsupported ecosystem" do
      purl = PurlParser.generate_purl(ecosystem: "unsupported", package_name: "package")
      assert_nil purl
    end

    should "handle nil ecosystem" do
      purl = PurlParser.generate_purl(ecosystem: nil, package_name: "package")
      assert_nil purl
    end
  end

  context "missing purl types" do
    {
      "pkg:composer/symfony/http-kernel@6.0.0" => ["packagist", "symfony/http-kernel"],
      "pkg:hex/phoenix@1.7.0" => ["hex", "phoenix"],
      "pkg:pub/http@1.1.0" => ["pub", "http"],
      "pkg:githubactions/actions/checkout@v4" => ["actions", "actions/checkout"],
      "pkg:swift/github.com/vapor/vapor@4.0.0" => ["swift", "github.com/vapor/vapor"]
    }.each do |purl, (ecosystem, package_name)|
      should "parse #{purl}" do
        result = PurlParser.parse(purl)
        assert_equal ecosystem, result[:ecosystem]
        assert_equal package_name, result[:package_name]
      end
    end
  end

  context ".generate_purl for each ecosystem" do
    {
      ["go", "github.com/gorilla/mux"] => "pkg:golang/github.com/gorilla/mux",
      ["npm", "@babel/core"] => "pkg:npm/%40babel/core",
      ["maven", "org.apache.logging.log4j:log4j-core"] => "pkg:maven/org.apache.logging.log4j/log4j-core",
      ["packagist", "symfony/http-kernel"] => "pkg:composer/symfony/http-kernel",
      ["hex", "phoenix"] => "pkg:hex/phoenix",
      ["pub", "http"] => "pkg:pub/http",
      ["actions", "actions/checkout"] => "pkg:githubactions/actions/checkout",
      ["swift", "github.com/vapor/vapor"] => "pkg:swift/github.com/vapor/vapor"
    }.each do |(ecosystem, package_name), expected|
      should "generate #{expected}" do
        assert_equal expected, PurlParser.generate_purl(ecosystem: ecosystem, package_name: package_name)
      end
    end

    should "round trip through parse" do
      %w[go:github.com/gorilla/mux npm:@babel/core maven:org.apache.logging.log4j:log4j-core packagist:symfony/http-kernel
         hex:phoenix pub:http actions:actions/checkout swift:github.com/vapor/vapor rubygems:rails].each do |pair|
        ecosystem, package_name = pair.split(":", 2)
        result = PurlParser.parse(PurlParser.generate_purl(ecosystem: ecosystem, package_name: package_name))
        assert_equal [ecosystem, package_name], [result[:ecosystem], result[:package_name]], pair
      end
    end

    should "generate deb and apk purls with the distribution as namespace" do
      assert_equal "pkg:deb/debian/openssl@3.0.0", PurlParser.generate_purl(ecosystem: "debian", package_name: "openssl", version: "3.0.0")
      assert_equal "pkg:apk/alpine/openssl", PurlParser.generate_purl(ecosystem: "alpine", package_name: "openssl")
    end

    should "return nil for an ecosystem with no purl type" do
      assert_nil PurlParser.generate_purl(ecosystem: "android", package_name: "x")
    end
  end
end
