package deps

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/walk"
)

// each of these once gave nothing, or the wrong version
func TestNothingHidesADependency(t *testing.T) {
	const bc = "org.bouncycastle:bcprov-jdk18on 1.70"
	pom := func(deps, extra string) string {
		return "<project>" + extra + "<dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>" + deps + "</version></dependency></dependencies></project>"
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string //"file line name version level"
	}{
		{"maven parent", map[string]string{"pom.xml": "<project><properties><bc.version>1.70</bc.version></properties></project>", "app/pom.xml": pom("${bc.version}", "")}, []string{"app/pom.xml 1 " + bc + " medium"}},
		{"maven commented", map[string]string{"pom.xml": "<project><properties><!-- <bc.version>1.80</bc.version> --><bc.version>1.70</bc.version></properties></project>", "app/pom.xml": pom("${bc.version}", "")}, []string{"app/pom.xml 1 " + bc + " medium"}},
		{"gradle spaced properties", map[string]string{"gradle.properties": "bcVersion = 1.70\n", "build.gradle": "dependencies { implementation \"org.bouncycastle:bcprov-jdk18on:$bcVersion\" }\n"}, []string{"build.gradle 1 " + bc + " medium"}},
		{"go replace by a fork", map[string]string{"go.mod": "module a\n\ngo 1.24\n\nrequire github.com/cloudflare/circl v1.3.7\n\nreplace github.com/cloudflare/circl => github.com/me/circl v1.3.8\n"}, []string{"go.mod 5 github.com/cloudflare/circl v1.3.7 medium"}},
		{"text about requirements", map[string]string{"security-requirements.txt": "pycrypto must not be used\nCryptography: TLS 1.2 or newer\n"}, nil},
		{"go replaces", map[string]string{"go.mod": "module a\n\ngo 1.24\n\nrequire github.com/cloudflare/circl v1.6.1\n\nreplace github.com/cloudflare/circl => github.com/cloudflare/circl v1.6.2\n\nreplace github.com/cloudflare/circl v1.6.1 => github.com/cloudflare/circl v1.3.7\n"}, []string{"go.mod 5 github.com/cloudflare/circl v1.3.7 medium"}},
		{"compiled requirements", map[string]string{"requirements.in": "cryptography>=40\n", "requirements.txt": "cryptography==50.0.0\n"}, []string{"requirements.txt 1 cryptography 50.0.0 ok"}},
		{"maven unknown", map[string]string{"pom.xml": pom("${bc.version}", "")}, []string{"pom.xml 1 org.bouncycastle:bcprov-jdk18on info"}},
		{"maven managed elsewhere", map[string]string{"pom.xml": "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId></dependency></dependencies></project>"}, nil},
		{"gradle plus", map[string]string{"build.gradle": "def bcVersion = '1.70'\ndependencies {\n implementation 'org.bouncycastle:bcprov-jdk18on:' + bcVersion\n}\n"}, []string{"build.gradle 3 " + bc + " medium"}},
		{"gradle map", map[string]string{"build.gradle": "ext.versions = [junit: '5.1', bouncycastle: '1.70']\ndependencies {\n implementation \"org.bouncycastle:bcprov-jdk18on:${versions.bouncycastle}\"\n}\n"}, []string{"build.gradle 3 " + bc + " medium"}},
		{"gradle root", map[string]string{"build.gradle": "ext { bcVersion = '1.70' }\n", "app/build.gradle": "dependencies { implementation \"org.bouncycastle:bcprov-jdk18on:$bcVersion\" }\n"}, []string{"app/build.gradle 1 " + bc + " medium"}},
		{"gradle root properties", map[string]string{"gradle.properties": "bcVersion=1.70\n", "app/build.gradle.kts": "dependencies { implementation(\"org.bouncycastle:bcprov-jdk18on:$bcVersion\") }\n"}, []string{"app/build.gradle.kts 1 " + bc + " medium"}},
		{"gradle own file", map[string]string{"gradle/dependencies.gradle": "ext.libs = [bc: 'org.bouncycastle:bcprov-jdk18on:1.70']\n"}, []string{"gradle/dependencies.gradle 1 " + bc + " medium"}},
		{"gradle lock", map[string]string{"gradle.lockfile": "org.bouncycastle:bcprov-jdk18on:1.70=compileClasspath\n"}, []string{"gradle.lockfile 1 " + bc + " medium"}},
		{"catalog table", map[string]string{"gradle/libs.versions.toml": "[versions]\nbc = \"1.70\"\n[libraries.bc]\nmodule = \"org.bouncycastle:bcprov-jdk18on\"\nversion.ref = \"bc\"\n"}, []string{"gradle/libs.versions.toml 3 " + bc + " medium"}},
		{"catalog strictly", map[string]string{"gradle/libs.versions.toml": "[libraries]\nbc = { module = \"org.bouncycastle:bcprov-jdk18on\", version = { strictly = \"1.70\" } }\n"}, []string{"gradle/libs.versions.toml 2 " + bc + " medium"}},
		{"msbuild same file", map[string]string{"a.csproj": "<Project><PropertyGroup><BcVersion>2.4.0</BcVersion></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(BcVersion)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"msbuild conditions", map[string]string{"a.csproj": "<Project><PropertyGroup Condition=\"'$(Old)' == '1'\"><BcVersion>1.0.0</BcVersion></PropertyGroup><PropertyGroup><BcVersion>2.0.0</BcVersion><BcVersion>2.4.0</BcVersion></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(BcVersion)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"nuget lock above the minimum", map[string]string{"a.csproj": "<Project><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"2.3.0\" /></ItemGroup></Project>", "packages.lock.json": "{\"version\":1,\"dependencies\":{\"net8.0\":{\"BouncyCastle.Cryptography\":{\"resolved\":\"2.4.0\"}}}}"}, []string{"packages.lock.json 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"conan overrides", map[string]string{"conan.lock": "{\n \"requires\": [\"openssl/3.5.0#a\"],\n \"overrides\": {\"openssl/1.1.1k\": [\"openssl/3.5.0\"]}\n}\n"}, []string{"conan.lock 2 openssl 3.5.0 ok"}},
		{"msbuild older for one target", map[string]string{"a.csproj": "<Project><PropertyGroup><V>2.7.0</V></PropertyGroup><PropertyGroup Condition=\"'$(TargetFramework)' == 'net462'\"><V>2.4.0</V></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(V)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"msbuild default", map[string]string{"a.csproj": "<Project><PropertyGroup><V>2.7.0</V><V Condition=\"'$(V)' == ''\">2.4.0</V></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(V)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.7.0 ok"}},
		{"msbuild default after a condition", map[string]string{"a.csproj": "<Project><PropertyGroup><V Condition=\"'$(T)' == '1'\">2.7.0</V><V Condition=\"'$(V)' == ''\">2.4.0</V></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(V)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"msbuild reference under a condition", map[string]string{"a.csproj": "<Project><PropertyGroup><V>2.7.0</V><V Condition=\"'$(T)' == '1'\">$(W)</V></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(V)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.7.0 ok"}},
		{"msbuild other empty property", map[string]string{"a.csproj": "<Project><PropertyGroup><V>2.7.0</V><V Condition=\"'$(New)' == ''\">2.4.0</V></PropertyGroup><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(V)\" /></ItemGroup></Project>"}, []string{"a.csproj 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"msbuild above", map[string]string{"eng/Versions.props": "<Project><PropertyGroup><BcVersion>2.4.0</BcVersion></PropertyGroup></Project>", "src/a/a.csproj": "<Project><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"$(bcversion)\" /></ItemGroup></Project>"}, []string{"src/a/a.csproj 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"python names", map[string]string{"dev-requirements.txt": "pycrypto==2.6.1\n", "b/requirements.in": "pycrypto\n", "c/pylock.toml": "[[packages]]\nname = \"pycrypto\"\nversion = \"2.6.1\"\n"},
			[]string{"b/requirements.in 1 pycrypto high", "c/pylock.toml 2 pycrypto 2.6.1 high", "dev-requirements.txt 1 pycrypto 2.6.1 high"}},
		{"conda", map[string]string{"environment.yml": "channels:\n  - conda-forge\ndependencies:\n  - python=3.11\n  - cryptography=41.0.0=py311\n  - pip:\n    - pycrypto==2.6.1\n"}, []string{"environment.yml 5 cryptography 41.0.0 medium", "environment.yml 7 pycrypto 2.6.1 high"}},
		{"setup.py", map[string]string{"setup.py": "setup(name=\"x\", keywords=[\"pycryptodome\"],\n  install_requires=[\"pycrypto\", \"requests\"], extras_require={\"ecdsa\": [\"six\"]})\n"}, []string{"setup.py 2 pycrypto high"}},
		{"conan lock", map[string]string{"conan.lock": "{\n \"requires\": [\n  \"openssl/1.1.1k#abc%1.2\"\n ]\n}\n"}, []string{"conan.lock 3 openssl 1.1.1k high", "conan.lock 3 openssl 1.1.1k medium"}},
		{"uv lock and another project", map[string]string{"uv.lock": "[[package]]\nname = \"cryptography\"\nversion = \"50.0.0\"\n", "pyproject.toml": "[project]\ndependencies = [\"cryptography>=40\"]\n", "docker/requirements.txt": "cryptography==3.4.8\n"},
			[]string{"docker/requirements.txt 1 cryptography 3.4.8 medium", "uv.lock 2 cryptography 50.0.0 ok"}},
		{"cargo lock and another workspace", map[string]string{"Cargo.lock": "[[package]]\nname = \"rustls\"\nversion = \"0.23.30\"\n", "Cargo.toml": "[dependencies]\nrustls = \"0.23\"\n", "tools/Cargo.toml": "[workspace]\n[dependencies]\nrustls = \"0.21\"\n"},
			[]string{"Cargo.lock 2 rustls 0.23.30 ok", "tools/Cargo.toml 3 rustls 0.21 medium"}},
		{"cargo dotted", map[string]string{"Cargo.toml": "[dependencies]\nrustls.version = \"0.21\"\nrustls.features = [\"ring\"]\n"}, []string{"Cargo.toml 2 rustls 0.21 medium"}},
		{"swift lines", map[string]string{"Package.swift": "let p = Package(\n dependencies: [\n  .package(\n   url: \"https://github.com/apple/swift-crypto.git\",\n   from: \"3.0.0\"\n  ),\n ])\n"}, []string{"Package.swift 4 swift-crypto 3.0.0 medium"}},
		{"vcpkg features", map[string]string{"vcpkg.json": "{\"features\": {\"tls\": {\"dependencies\": [{\"name\": \"openssl\", \"version>=\": \"1.1.1\"}]}}}"}, []string{"vcpkg.json 1 openssl >=1.1.1 medium"}},
		{"nuget lock on one line", map[string]string{"packages.lock.json": "{\"version\":1,\"dependencies\":{\"net8.0\":{\"BouncyCastle.Cryptography\":{\"type\":\"Direct\",\"resolved\":\"2.4.0\"}}}}"}, []string{"packages.lock.json 1 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"nuget lock names it twice", map[string]string{"packages.lock.json": "{\"version\":1,\"dependencies\":{\"net8.0\":{\n\"A\":{\"resolved\":\"1.0.0\",\"dependencies\":{\n\"BouncyCastle.Cryptography\":\"2.3.0\"}},\n\"BouncyCastle.Cryptography\":{\"resolved\":\"2.4.0\"}}}}"}, []string{"packages.lock.json 4 BouncyCastle.Cryptography 2.4.0 medium"}},
		{"toml text with a bracket", map[string]string{"pyproject.toml": "[tool.x]\nnote = \"\"\"\na [ b\n\"\"\"\n[project]\ndependencies = [\"pycrypto\"]\n"}, []string{"pyproject.toml 6 pycrypto high"}},
		{"yarn alias", map[string]string{"yarn.lock": "\"old@npm:elliptic@^6.5.4\":\n  version \"6.5.4\"\n"}, []string{"yarn.lock 1 elliptic 6.5.4 info"}},
		{"go replace", map[string]string{"go.mod": "module a\n\ngo 1.24\n\nrequire github.com/cloudflare/circl v1.6.1\n\nreplace github.com/cloudflare/circl => github.com/cloudflare/circl v1.3.7\n"}, []string{"go.mod 5 github.com/cloudflare/circl v1.3.7 medium"}},
		{"poetry list", map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\ncryptography = [{version = \"^50\", python = \">=3.9\"}, {version = \"^41\", python = \"<3.9\"}]\n"}, []string{"pyproject.toml 2 cryptography ^41 medium"}},
	} {
		dir := t.TempDir()
		for name, body := range c.files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		list, err := walk.List(dir, walk.Options{})
		if err != nil {
			t.Fatal(err)
		}
		set, _ := rules.NewSet(nil)
		fs, _, err := ScanFiles(list, set, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range fs {
			if f.Package != nil && !strings.HasSuffix(f.RuleID, "-eol") {
				got = append(got, strings.Join([]string{f.Location.Path, strconv.Itoa(f.Location.Line), f.Algorithm, string(f.Level)}, " "))
			}
		}
		sort.Strings(got)
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
