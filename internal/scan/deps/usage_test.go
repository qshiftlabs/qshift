package deps

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

func scanUsage(t *testing.T, files map[string]string) map[string]model.Finding {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list, err := walk.List(root, walk.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs, _, err := ScanFiles(list, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	MarkUsage(fs, list, nil)
	out := map[string]model.Finding{}
	for _, f := range fs {
		if f.RuleID != "dep-end-of-support" && f.Package != nil {
			out[f.Package.Name] = f
		}
	}
	return out
}

func TestMarkUsage(t *testing.T) {
	got := scanUsage(t, map[string]string{
		"requirements.txt": "cryptography==42.0.0\npycryptodome==3.20.0\npycrypto==2.6.1\n",
		"app/main.py":      "import os\nfrom Crypto.Cipher import AES\n",
		"web/package.json": `{"dependencies": {"node-forge": "1.3.1", "elliptic": "6.5.4"}}`,
		"web/index.ts":     "import forge from 'node-forge';\n",
		"conanfile.txt":    "[requires]\nopenssl/3.0.15\n",
	})
	cases := []struct {
		name  string
		usage string
		level model.Level
	}{
		{"cryptography", UsageNotImported, model.LevelInfo},
		{"pycryptodome", UsageImported, model.LevelMedium},
		//weak today: stays high even when nothing imports it
		{"pycrypto", UsageImported, model.LevelHigh},
		{"node-forge", UsageImported, model.LevelInfo},
		{"elliptic", UsageNotImported, model.LevelInfo},
		//no C or C++ files: unknown
		{"openssl", "", model.LevelMedium},
	}
	for _, c := range cases {
		f, ok := got[c.name]
		if !ok {
			t.Errorf("%s: no finding", c.name)
			continue
		}
		if f.Usage != c.usage || f.Level != c.level {
			t.Errorf("%s: usage %q level %s, want %q %s (%s)", c.name, f.Usage, f.Level, c.usage, c.level, f.Description)
		}
	}
}

// a ready library counts only when the code imports it: a lock file alone never makes a project ready
func TestMarkUsageReady(t *testing.T) {
	indirect := scanUsage(t, map[string]string{
		"go.mod":  "module x\n\ngo 1.25\n\nrequire github.com/cloudflare/circl v1.6.3 // indirect\n",
		"main.go": "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println() }\n",
	})
	if f := indirect["github.com/cloudflare/circl"]; f.Usage != UsageNotImported || f.Level != model.LevelInfo {
		t.Errorf("indirect circl: usage %q level %s, want not-imported info", f.Usage, f.Level)
	}
	direct := scanUsage(t, map[string]string{
		"go.mod":  "module x\n\ngo 1.25\n\nrequire github.com/cloudflare/circl v1.6.3\n",
		"main.go": "package main\n\nimport _ \"github.com/cloudflare/circl/sign/mldsa/mldsa87\"\n",
	})
	if f := direct["github.com/cloudflare/circl"]; f.Usage != UsageImported || f.Level != model.LevelOK {
		t.Errorf("imported circl: usage %q level %s, want imported ok", f.Usage, f.Level)
	}
}

func TestUsagePatterns(t *testing.T) {
	libs, err := Libraries()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*Library{}
	for _, l := range libs {
		byID[l.ID] = l
	}
	cases := []struct {
		id, eco, code string
		want          bool
	}{
		{"dep-pypi-cryptography", "pypi", "from cryptography.hazmat.primitives import hashes", true},
		{"dep-pypi-cryptography", "pypi", "import os, cryptography", true},
		{"dep-pypi-cryptography", "pypi", "from . import cryptography", false},
		{"dep-maven-bouncycastle", "maven", "Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());", true},
		{"dep-nuget-bouncycastle", "nuget", "var r = new Org.BouncyCastle.Security.SecureRandom();", true},
		{"dep-nuget-bouncycastle", "nuget", "@using Org.BouncyCastle.Crypto", true},
		{"dep-nuget-bouncycastle", "nuget", "//Org.BouncyCastle is nice", false},
		{"dep-pypi-cryptography", "pypi", "   \"from cryptography.fernet import Fernet\\n\",", true},
		{"dep-pypi-cryptography", "pypi", "m = importlib.import_module(\"cryptography.fernet\")", true},
		{"dep-cargo-rustls", "cargo", "extern crate rustls;", true},
		{"dep-nuget-bouncycastle", "nuget", "    private Org.BouncyCastle.Crypto.IDigest d;", true},
		{"dep-pypi-cryptography", "pypi", "# cryptography is great", false},
		{"dep-maven-bouncycastle", "maven", "import org.bouncycastle.jce.provider.BouncyCastleProvider;", true},
		{"dep-nuget-bouncycastle", "nuget", "using Org.BouncyCastle.Crypto;", true},
		{"dep-go-circl", "golang", "import \"github.com/cloudflare/circl/kem/mlkem/mlkem768\"", true},
		{"dep-cargo-liboqs", "cargo", "let kem = oqs::kem::Kem::new(alg);", true},
		{"dep-composer-phpseclib", "composer", "use phpseclib3\\Crypt\\RSA;", true},
		{"dep-c-libsodium", "conan", "#include <sodium.h>", true},
		{"dep-c-openssl", "vcpkg", "#include <openssl/evp.h>", true},
		{"dep-c-openssl", "vcpkg", "#include <opensslv.h>", false},
		{"dep-npm-classic-only", "npm", "const forge = require('node-forge')", true},
		{"dep-npm-classic-only", "npm", "import x from 'elliptic-curve'", false},
		{"dep-gem-classic-only", "rubygems", "require 'json/jwt'", true},
		{"dep-gem-classic-only", "rubygems", "require \"jwtx\"", false},
		{"dep-swift-crypto", "swift", "@_implementationOnly import Crypto", true},
		{"dep-swift-crypto", "swift", "import CryptoKit", false},
		{"dep-swift-classic-only", "cocoapods", "import CryptoSwift", true},
	}
	for _, c := range cases {
		var q []string
		pkg := byID[c.id].Names[0]
		if c.id == "dep-npm-classic-only" {
			pkg = "node-forge"
		}
		for _, n := range importNames(byID[c.id], c.eco, pkg) {
			q = append(q, regexpQuote(n))
		}
		re := compileUsage(c.eco, q)
		if re == nil || re.MatchString(c.code) != c.want {
			t.Errorf("%s %q: want %v", c.id, c.code, c.want)
		}
	}
}

func TestUsageRustRename(t *testing.T) {
	got := scanUsage(t, map[string]string{
		"Cargo.toml":  "[package]\nname = \"a\"\n\n[dependencies]\nring = \"0.17\"\n",
		"src/main.rs": "use ring as r;\nfn main() { r::digest::digest(&r::digest::SHA256, b\"x\"); }\n",
	})
	if f, ok := got["ring"]; ok && f.Usage != UsageImported {
		t.Errorf("ring: usage %q", f.Usage)
	} else if !ok {
		t.Error("ring: no finding")
	}
}

func TestUsageNamesDirectDependency(t *testing.T) {
	got := scanUsage(t, map[string]string{
		"package-lock.json": `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"server": "1"}}, "node_modules/server": {"version": "1.0.0", "dependencies": {"node-forge": "1"}}, "node_modules/node-forge": {"version": "1.3.1"}}}`,
		"index.js":          "import s from 'server';\n",
	})
	f := got["node-forge"]
	if f.Package == nil || f.Package.Via != "server" || !strings.Contains(f.Description, ". It comes in with server (npm ls node-forge shows every path).") {
		t.Errorf("%+v", f)
	}
}

// a library the project asks for itself is not called one that came in with another; the name of the provider is a use
func TestUsageOwnManifest(t *testing.T) {
	got := scanUsage(t, map[string]string{"requirements.txt": "cryptography==42.0.0\n", "a.py": "import os\n",
		"pom.xml": "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.70</version></dependency></dependencies></project>",
		"A.java":  "class A { Object c = Cipher.getInstance(\"AES/GCM/NoPadding\", \"BC\"); }\n"})
	if f := got["cryptography"]; f.Usage != UsageNotImported || strings.Contains(f.Description, "another package") {
		t.Errorf("cryptography: %s %q", f.Usage, f.Description)
	}
	if f := got["org.bouncycastle:bcprov-jdk18on"]; f.Usage != UsageImported {
		t.Errorf("bouncy castle: %s", f.Usage)
	}
}
