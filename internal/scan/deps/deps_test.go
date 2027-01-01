package deps

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/walk"
)

func TestLibrariesLoad(t *testing.T) {
	libs, err := Libraries()
	if err != nil {
		t.Fatal(err)
	}
	if len(libs) < 20 {
		t.Fatalf("only %d libraries", len(libs))
	}
	for _, l := range libs {
		if l.Below != "" && versionParts(l.Below) == nil {
			t.Errorf("%s: below %q is not a version", l.ID, l.Below)
		}
		if l.Below == "" && l.Good != "" {
			t.Errorf("%s: good without below", l.ID)
		}
	}
}

func TestScanCorpus(t *testing.T) {
	fs, n, err := Scan("../../../testdata/deps", nil, Options{Now: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if n != 39 {
		t.Errorf("read %d files, want 39", n)
	}
	var got []string
	for _, f := range fs {
		got = append(got, fmt.Sprintf("%s:%d %s %s", f.Location.Path, f.Location.Line, f.RuleID, f.Level))
	}
	want := []string{
		"bun/bun.lock:13 dep-npm-classic-only info",
		"cpp/conanfile.txt:2 dep-c-openssl medium",
		"cpp/conanfile.txt:2 dep-end-of-support high",
		"cpp/conanfile.txt:3 dep-c-mbedtls info",
		"cpp2/vcpkg.json:4 dep-c-openssl-ok ok",
		"cpp2/vcpkg.json:5 dep-c-libsodium info",
		"cpp2/vcpkg.json:9 dep-c-wolfssl medium",
		"dart/pubspec.lock:17 dep-pub-classic-only info",
		"dart/pubspec.yaml:15 dep-pub-classic-only info",
		"dotnet/App.csproj:3 dep-nuget-bouncycastle medium",
		"dotnet/App.csproj:4 dep-nuget-bouncycastle-old medium",
		"dotnet/legacy/packages.config:3 dep-nuget-bouncycastle-old medium",
		"dotnet2/packages.lock.json:5 dep-nuget-bouncycastle medium",
		"elixir/mix.lock:3 dep-hex-classic-only info",
		"elixir/mix.lock:4 dep-hex-classic-only info",
		"erlang/rebar.config:5 dep-hex-classic-only info",
		"erlang/rebar.config:6 dep-hex-classic-only info",
		"erlang2/rebar.lock:3 dep-hex-classic-only info",
		"go/go.mod:3 go-mod-pq-tls-off medium",
		"go/go.mod:7 go-godebug-pq-off critical",
		"go/go.mod:10 dep-go-circl medium",
		"gradle/build.gradle.kts:4 dep-maven-bouncycastle-ok ok",
		"gradle/gradle/libs.versions.toml:5 dep-maven-bouncycastle medium",
		"ios/Podfile.lock:2 dep-swift-classic-only info",
		"ios/Podfile.lock:5 dep-swift-classic-only info",
		"lua/kong-3.9.0-0.rockspec:7 dep-luarocks-resty-openssl medium",
		"lua/kong-3.9.0-0.rockspec:8 dep-luarocks-classic-only info",
		"lua2/luarocks.lock:3 dep-luarocks-resty-openssl-ok ok",
		"lua2/luarocks.lock:4 dep-luarocks-classic-only info",
		"maven/pom.xml:9 dep-maven-bouncycastle medium",
		"maven/pom.xml:14 dep-maven-bouncycastle-old-line medium",
		"maven/pom.xml:19 dep-maven-bouncycastle-tls-ok ok",
		"node/package-lock.json:7 dep-npm-classic-only info",
		"node/package-lock.json:8 dep-npm-classic-only info",
		"node/package.json:8 dep-npm-classic-only info",
		"php/composer.lock:4 dep-composer-phpseclib info",
		"pipenv/Pipfile.lock:4 dep-pypi-pycryptodome medium",
		"pnpm/pnpm-lock.yaml:5 dep-npm-classic-only info",
		"poetry/poetry.lock:6 dep-pypi-cryptography-ok ok",
		"poetry/pyproject.toml:4 dep-pypi-pycryptodome medium",
		"py/pyproject.toml:4 dep-pypi-cryptography medium",
		"py/pyproject.toml:9 dep-pypi-pycryptodome-ok ok",
		"py/requirements.txt:2 dep-pypi-cryptography medium",
		"py/requirements.txt:4 dep-pypi-pycrypto high",
		"py/requirements.txt:6 dep-pypi-pycryptodome medium",
		"py/requirements.txt:7 dep-pypi-liboqs info",
		"ruby/Gemfile.lock:5 dep-gem-classic-only info",
		"ruby/Gemfile.lock:8 dep-gem-classic-only info",
		"ruby/signer.gemspec:5 dep-gem-classic-only info",
		"rust/Cargo.lock:4 dep-cargo-ring info",
		"rust/Cargo.lock:8 dep-cargo-rustls-ok ok",
		"rust/Cargo.toml:6 dep-cargo-rustls-ring-only medium",
		"swift/Package.resolved:5 dep-swift-classic-only info",
		"swift/Package.resolved:14 dep-swift-crypto medium",
		"swift2/Package.swift:7 dep-swift-crypto medium",
		"yarn/yarn.lock:4 dep-npm-classic-only info",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s\n\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, f := range fs {
		if f.Kind == model.KindDependency && (f.Package == nil || f.Fix == "" || f.Description == "") {
			t.Errorf("%s: dependency finding without package, fix or description", f.Location)
		}
	}
}

func TestRangeConfidence(t *testing.T) {
	fs, _, err := Scan("../../../testdata/deps/py", nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Package == nil {
			continue
		}
		if f.Package.Exact != (f.Confidence == "high") && f.Package.Version != "" && f.Level != model.LevelOK {
			t.Errorf("%s %s: exact %v but confidence %s", f.Location, f.Package.Version, f.Package.Exact, f.Confidence)
		}
		if !f.Package.Exact && strings.Contains(f.Package.PURL, "@") {
			t.Errorf("%s: range %q got a purl version", f.Location, f.Package.Version)
		}
	}
}

func TestExclude(t *testing.T) {
	fs, _, err := Scan("../../../testdata/deps", nil, Options{Exclude: func(rel string, _ bool) bool {
		return rel == "py" || rel == "go/go.mod"
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasPrefix(f.Location.Path, "py/") || f.Location.Path == "go/go.mod" {
			t.Errorf("excluded path reported: %s", f.Location)
		}
	}
}

func TestLowerBound(t *testing.T) {
	cases := map[string]string{
		">=42,<52":      "42",
		"^1.3.1":        "1.3.1",
		"~=46.0":        "46.0",
		"[1.78,1.80)":   "1.78",
		"(,1.80]":       "0",
		"<48":           "0",
		"1.3.*":         "1.3",
		"*":             "",
		"":              "",
		">=1.2 || ^0.9": "0.9",
		"v1.5.0":        "1.5.0",
	}
	for in, want := range cases {
		got, ok := lowerBound(in)
		if want == "" {
			if ok {
				t.Errorf("lowerBound(%q) = %q, want none", in, got)
			}
			continue
		}
		if got != want {
			t.Errorf("lowerBound(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.78.1", "1.79", -1},
		{"v1.5.0", "1.5", 0},
		{"0.23.31", "0.23.27", 1},
		{"2.8.0-beta", "2.5.0", 1},
		{"3.0.13", "3.5.0", -1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParsersEdgeCases(t *testing.T) {
	t.Run("cargo rename and exact", func(t *testing.T) {
		f := &file{lines: splitLines([]byte("[dependencies]\ntls = { package = \"rustls\", version = \"=0.21.0\" }\n"))}
		parseCargoToml(f, []byte(strings.Join(f.lines, "\n")))
		if len(f.deps) != 1 || f.deps[0].name != "rustls" || !f.deps[0].exact || f.deps[0].version != "=0.21.0" {
			t.Fatalf("got %+v", f.deps)
		}
	})
	t.Run("gem platform suffix, Package.resolved version 1, Package.swift forms", func(t *testing.T) {
		f := &file{lines: splitLines([]byte("GEM\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n    jwt (2.9.3)\n      base64\nPLATFORMS\n    ruby (1.0)\n"))}
		parseGemfileLock(f, nil)
		if len(f.deps) != 2 || f.deps[0].version != "1.16.0" || f.deps[1].name != "jwt" {
			t.Fatalf("gems %+v", f.deps)
		}
		f = &file{lines: splitLines([]byte("{\"object\": {\"pins\": [{\"package\": \"CryptoSwift\", \"repositoryURL\": \"u\",\n\"state\": {\"branch\": null, \"revision\": \"r\",\n\"version\": \"1.4.0\"}}]}, \"version\": 1}"))}
		parsePackageResolved(f, nil)
		if len(f.deps) != 1 || f.deps[0].name != "CryptoSwift" || f.deps[0].version != "1.4.0" || f.deps[0].line != 1 {
			t.Fatalf("resolved v1 %+v", f.deps)
		}
		f = &file{lines: splitLines([]byte(".package(url: \"https://github.com/apple/swift-crypto\", exact: \"3.1.0\"),\n.package(name: \"X\", url: \"https://github.com/a/BlueRSA.git\", .upToNextMinor(from: \"1.0.200\"))\n"))}
		parsePackageSwift(f, nil)
		if len(f.deps) != 2 || f.deps[0].name != "swift-crypto" || !f.deps[0].exact || f.deps[1].name != "BlueRSA" || f.deps[1].version != "1.0.200" || f.deps[1].exact {
			t.Fatalf("Package.swift %+v", f.deps)
		}
	})
	t.Run("big npm lock stays fast and keeps lines", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("{\"lockfileVersion\": 3, \"packages\": {\n")
		for i := 0; i < 200000; i++ {
			fmt.Fprintf(&b, "  \"node_modules/p%d\": {\"version\": \"1.0.%d\"},\n", i, i)
		}
		b.WriteString("  \"node_modules/a/node_modules/node-forge\": {\"version\": \"1.3.0\"}\n}}\n")
		src := []byte(b.String())
		f := &file{lines: splitLines(src)}
		start := time.Now()
		parsePackageLock(f, src)
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("took %s", d)
		}
		for _, d := range f.deps {
			if d.name == "node-forge" && d.line != 200002 {
				t.Fatalf("node-forge on line %d", d.line)
			}
		}
		if len(f.deps) != 200001 {
			t.Fatalf("%d deps", len(f.deps))
		}
	})
	t.Run("json key index skips values and escapes", func(t *testing.T) {
		src := []byte("{\"a\": \"b\\\":\", \"b\":\n 1, \"a\" : 2}")
		f := &file{}
		if got := f.keyOffset(src, "b", 0); got != 14 {
			t.Fatalf("b at %d", got)
		}
		if got := f.keyOffset(src, "a", 2); got != 23 {
			t.Fatalf("second a at %d", got)
		}
		if got := f.lineAt(src, 23); got != 2 {
			t.Fatalf("line %d", got)
		}
	})
	t.Run("npm lock names the direct dependency", func(t *testing.T) {
		src := []byte(`{"lockfileVersion": 3, "packages": {
  "": {"dependencies": {"server": "1", "elliptic": "6"}, "devDependencies": {"bundler": "2"}},
  "packages/app": {"name": "app", "version": "1.0.0", "dependencies": {"signer": "1"}},
  "node_modules/app": {"resolved": "packages/app", "link": true},
  "node_modules/server": {"version": "1.0.0", "dependencies": {"middle": "1"}},
  "node_modules/bundler": {"version": "2.0.0", "devDependencies": {"never": "1"}, "dependencies": {"node-forge": "1"}},
  "node_modules/middle": {"version": "1.0.0", "dependencies": {"node-forge": "0.10", "elliptic": "6"}},
  "node_modules/middle/node_modules/node-forge": {"version": "0.10.0"},
  "node_modules/node-forge": {"version": "1.3.1"},
  "node_modules/elliptic": {"version": "6.5.7"},
  "node_modules/never": {"version": "1.0.0"},
  "packages/app/node_modules/signer": {"version": "1.0.0", "optionalDependencies": {"@noble/curves": "1"}},
  "node_modules/@noble/curves": {"version": "1.8.0"}
}}`)
		f := &file{lines: splitLines(src)}
		parsePackageLock(f, src)
		got := map[string]string{}
		for _, d := range f.deps {
			got[d.name+" "+d.version] = d.via
		}
		want := map[string]string{"server 1.0.0": "", "bundler 2.0.0": "", "middle 1.0.0": "server", "node-forge 0.10.0": "server",
			"node-forge 1.3.1": "bundler", "elliptic 6.5.7": "", "never 1.0.0": "", "signer 1.0.0": "", "@noble/curves 1.8.0": "signer"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v\nwant %v", got, want)
		}
	})
	t.Run("npm alias", func(t *testing.T) {
		src := []byte(`{"dependencies": {"forge": "npm:node-forge@1.3.1", "x": "file:../x"}}`)
		f := &file{lines: splitLines(src)}
		parsePackageJSON(f, src)
		if len(f.deps) != 1 || f.deps[0].name != "node-forge" || f.deps[0].version != "1.3.1" {
			t.Fatalf("got %+v", f.deps)
		}
	})
	t.Run("pnpm v6 key with peers", func(t *testing.T) {
		n, v := pnpmKey("/@scope/node-forge@1.3.1(react@18.0.0)")
		if n != "@scope/node-forge" || v != "1.3.1" {
			t.Fatalf("got %s %s", n, v)
		}
		n, v = pnpmKey("/node-forge/1.3.1")
		if n != "node-forge" || v != "1.3.1" {
			t.Fatalf("v5 got %s %s", n, v)
		}
	})
	t.Run("go mod godebug block", func(t *testing.T) {
		src := []byte("module m\n\ngo 1.25\n\ngodebug (\n\tdefault=go1.21\n\ttlssecpmlkem=0\n)\n")
		f := &file{lines: splitLines(src)}
		parseGoMod(f, src)
		if len(f.extra) != 2 || f.extra[0].RuleID != GoDirectiveRule || f.extra[0].Location.Line != 6 ||
			f.extra[1].RuleID != GodebugRule || f.extra[1].Location.Line != 7 {
			t.Fatalf("got %+v", f.extra)
		}
	})
	t.Run("go mod godebug default new enough", func(t *testing.T) {
		src := []byte("module m\n\ngo 1.25\n\ngodebug default=go1.24\n")
		f := &file{lines: splitLines(src)}
		parseGoMod(f, src)
		if len(f.extra) != 1 || f.extra[0].RuleID != GoTLSDefaultRule || f.extra[0].Location.Line != 5 {
			t.Fatalf("got %+v", f.extra)
		}
	})
	t.Run("godebug weak settings", func(t *testing.T) {
		src := []byte("module m\n\ngo 1.25\n\ngodebug (\n\tx509sha1=1\n\trsa1024min=1\n)\n")
		f := &file{lines: splitLines(src)}
		parseGoMod(f, src)
		if len(f.extra) != 2 || f.extra[0].RuleID != GodebugWeakRule || f.extra[0].Location.Line != 6 || f.extra[0].Level != model.LevelHigh || f.extra[1].RuleID != GoTLSDefaultRule {
			t.Fatalf("go.mod: got %+v", f.extra)
		}
		env := "ENV GODEBUG=tlsrsakex=1,tlsmlkem=0\n"
		f = &file{lines: splitLines([]byte(env))}
		parseGodebugEnv(f, []byte(env))
		if len(f.extra) != 2 || f.extra[0].RuleID != GodebugRule || f.extra[1].RuleID != GodebugWeakRule || f.extra[1].Location.Line != 1 {
			t.Fatalf("env: got %+v", f.extra)
		}
	})
	t.Run("godebug env", func(t *testing.T) {
		cases := map[string]int{
			"FROM golang:1.25\nENV GODEBUG=tlsmlkem=0\n":                                    2,
			"env:\n  - name: GODEBUG\n    value: \"tlsrsakex=0,tlsmlkem=0\"\n":              3,
			"GODEBUG=tlssecpmlkem=0\n":                                                      1,
			"# GODEBUG=tlsmlkem=0 was needed for the old proxy\nGODEBUG=tlsrsakex=0\n":      0,
			"notes: remove tlsmlkem=0 / tlssecpmlkem=0 once the proxy is fixed\nother: 1\n": 0,
		}
		for src, line := range cases {
			f := &file{lines: splitLines([]byte(src))}
			parseGodebugEnv(f, []byte(src))
			if line == 0 && len(f.extra) != 0 || line > 0 && (len(f.extra) != 1 || f.extra[0].Location.Line != line) {
				t.Errorf("%q: got %+v", src, f.extra)
			}
		}
		for _, n := range []string{"Dockerfile", "deploy/app.yaml", ".env", ".env.production", "build.Dockerfile"} {
			if !Wanted(n) {
				t.Errorf("Wanted(%q) false", n)
			}
		}
	})
	t.Run("toml quoted header with =", func(t *testing.T) {
		src := []byte("[target.'cfg(target_os = \"linux\")'.dependencies]\nrustls = \"=0.21.0\"\n")
		es := parseTOML(src)
		if len(es) != 1 || es[0].table != `target.'cfg(target_os = "linux")'.dependencies` || es[0].key != "rustls" {
			t.Fatalf("got %+v", es)
		}
	})
	t.Run("lock files and the folders below", func(t *testing.T) {
		libs, err := Libraries()
		if err != nil {
			t.Fatal(err)
		}
		for lockName, want := range map[string]int{"poetry.lock": 2, "uv.lock": 1} {
			lock := &file{rel: lockName}
			lock.add("pypi", "pycrypto", "2.6.1", true, true, 1)
			tools := &file{rel: "tools/requirements.txt"}
			tools.add("pypi", "pycrypto", "2.6.1", true, false, 1)
			if got := evaluate([]*file{lock, tools}, libs, time.Now()); len(got) != want {
				t.Errorf("root %s: %d findings, want %d", lockName, len(got), want)
			}
		}
	})
	t.Run("msbuild property version", func(t *testing.T) {
		src := []byte(`<Project><ItemGroup><PackageReference Include="BouncyCastle.Cryptography" Version="$(Bc1Version)" /></ItemGroup></Project>`)
		f := &file{lines: splitLines(src)}
		parseMSBuild(f, src)
		if len(f.deps) != 1 || f.deps[0].version != "" {
			t.Fatalf("got %+v", f.deps)
		}
	})
	t.Run("requirements markers and urls", func(t *testing.T) {
		src := []byte("cryptography==46.0.1 ; python_version >= '3.9'\npycrypto @ https://example.com/pycrypto.tar.gz\n--index-url https://x\n")
		f := &file{lines: splitLines(src)}
		parseRequirements(f, src)
		if len(f.deps) != 2 || f.deps[0].version != "46.0.1" || !f.deps[0].exact || f.deps[1].version != "" {
			t.Fatalf("got %+v", f.deps)
		}
	})
}

// manifests in other encodings are read, and broken ones are named
func TestManifestEncodings(t *testing.T) {
	dir := t.TempDir()
	utf16le := func(s string) []byte {
		b := []byte{0xff, 0xfe}
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return b
	}
	files := map[string][]byte{
		"a/requirements.txt": utf16le("cryptography==41.0.0\r\npycrypto==2.6.1\r\n"),
		"b/requirements.txt": []byte("\xef\xbb\xbfpycrypto==2.6.1\n"),
		"c/package.json":     []byte("\xef\xbb\xbf{\"dependencies\":{\"node-forge\":\"1.3.1\"}}"),
		"d/pom.xml":          []byte("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<project><name>caf\xe9</name><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk15on</artifactId><version>1.60</version></dependency></dependencies></project>"),
		"e/a.csproj":         []byte("<?xml version=\"1.0\" encoding=\"windows-1252\"?>\n<Project><ItemGroup><PackageReference Include=\"BouncyCastle\" Version=\"1.8.9\" /></ItemGroup></Project>"),
		"f/pyproject.toml":   []byte("[tool.poetry.dependencies.pycrypto]\nversion = \"^2.6\"\n"),
		"g/package.json":     []byte("{\"dependencies\": {\"node-forge\": \"1.3.1\",}}"),
	}
	for name, b := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list, err := walk.List(dir, walk.Options{})
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(nil)
	if err != nil {
		t.Fatal(err)
	}
	var skipped []string
	fs, _, err := ScanFiles(list, set, Options{OnSkip: func(rel string, _ error) { skipped = append(skipped, rel) }})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range fs {
		got[strings.SplitN(f.Location.Path, "/", 2)[0]] = true
	}
	for _, d := range []string{"a", "b", "c", "d", "e", "f"} {
		if !got[d] {
			t.Errorf("%s: no finding", d)
		}
	}
	if len(skipped) != 1 || skipped[0] != "g/package.json" {
		t.Errorf("skipped %v", skipped)
	}
}
