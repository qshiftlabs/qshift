package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

func TestMarkHybrid(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"kem/hybrid/ckem.go":       "package hybrid\nvar k = mlkem.GenerateKey768() // ML-KEM-768\nvar p = ecdh.P256()\n",
		"kem/hybrid/classic.go":    "package hybrid\nvar p = ecdh.P256()\n",
		"signers/CompositeGen.cs":  "var q = new MLDsaSigner();\nvar g = new RsaKeyPairGenerator();\n",
		"lib/hybrid/x25519/kem.go": "package x25519\nvar p = ecdh.P256()\n",
		"lib/hybrid/pq/kem.go":     "package pq\nvar p = mlkem.GenerateKey768()\n",
		"crypto/hybrid.go":         "package crypto\nvar p = ecdh.P256()\n",
		"mlkem-hybrid/ec.go":       "package h\nvar p = ecdh.P256()\n",
		"mlkem-hybrid/pq.go":       "package h\nvar p = mlkem.GenerateKey768()\n",
		"crypto/pq.go":             "package crypto\nvar p = mlkem.GenerateKey768()\n",
		//a folder far up or a plan in a comment says nothing
		"hybrid-cloud/auth/jwt.go": "package auth\nvar k, _ = rsa.GenerateKey(r, 2048)\n",
		"hybrid-cloud/auth/tls.go": "package auth\nvar c = tls.X25519MLKEM768 // ML-KEM\n",
		"hybrid-cloud/jwt.go":      "package h\n// TODO: ML-DSA\nvar k, _ = rsa.GenerateKey(r, 2048)\n",
		"auth/keys.go":             "package auth\n// ML-KEM soon\nvar k, _ = rsa.GenerateKey(r, 2048)\n",
	}
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list, err := walk.List(dir, walk.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var fs []model.Finding
	for name := range files {
		fs = append(fs, model.Finding{Kind: model.KindSource, Level: model.LevelCritical, Location: model.Location{Path: name}})
	}
	MarkHybrid(fs, list, nil)
	want := map[string]model.Level{
		"kem/hybrid/ckem.go": model.LevelInfo, "signers/CompositeGen.cs": model.LevelInfo,
		//ML-KEM is in the file next to it
		"kem/hybrid/classic.go":    model.LevelInfo,
		"lib/hybrid/x25519/kem.go": model.LevelInfo, "lib/hybrid/pq/kem.go": model.LevelInfo, "crypto/hybrid.go": model.LevelInfo,
		"crypto/pq.go": model.LevelCritical, "mlkem-hybrid/ec.go": model.LevelInfo, "mlkem-hybrid/pq.go": model.LevelInfo,
		//no post-quantum algorithm in the folder, or no hybrid in the path
		"kem/other/hybridless.go": model.LevelCritical, "auth/keys.go": model.LevelCritical,
		"hybrid-cloud/auth/jwt.go": model.LevelCritical, "hybrid-cloud/auth/tls.go": model.LevelCritical, "hybrid-cloud/jwt.go": model.LevelCritical,
	}
	for _, f := range fs {
		if f.Level != want[f.Location.Path] {
			t.Errorf("%s: %s, want %s", f.Location.Path, f.Level, want[f.Location.Path])
		}
		if f.Level == model.LevelInfo && !strings.Contains(f.Description, "classic half") {
			t.Errorf("%s: no note", f.Location.Path)
		}
	}
}

func TestIsTestPath(t *testing.T) {
	for p, want := range map[string]bool{
		"test-d/api.ts": true, "helper/testhelpers/pki.go": true, "regress/misc/x.c": true, "acme/examples/a.py": true,
		"src/testing/x.go": true, "a/b_test.go": true, "src/com/example/App.java": false, "src/contest/x.go": false,
		"pkg/attestation/x.go": false, "lib/rsa.js": false,
		"wycheproof/testvectors_v1/x.json": true, "src/vectorstore/db.go": false,
		"fuzz/fuzz_targets/x.rs": true, "rust/protocol/fuzz/corpus/seed": true, "oss-fuzz/build.sh": true, "src/fuzzy/match.go": false,
		"spec/support/fake_s3.rb": true, "spec/helpers.lua": true, "specs/api.ts": true, "t/cert/test.key": true, "t/lib/server.lua": true,
		"spec/config.go": false, "pkg/spec/encryption.go": false, "spec/Rsa.java": false, "lib/inspect.rb": false, "contrib/t.go": false,
		"utility/unittest/server.key": true, "openssl/demos/certs/key.pem": true, "sample/sample-keys/client.key": true, "tools/example_keys/rsa.pem": true,
		"src/main/java/com/example/demo/App.java": false, "io/grpc/stub/ClientCalls.java": false, "src/sample/app.go": false,
		"crates/x/benches/sign.rs": true, "wolfcrypt/benchmark/benchmark.c": true, "bindings/rust/benchmarks/src/lib.rs": true, "apps/web/e2e/seed.ts": true,
		"bench/cli.py": false, "src/workbench/key.ts": false, "pkg/e2ee/session.go": false,
	} {
		if got := IsTestPath(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}

func TestIsTestPathIn(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"vectors/cryptography_vectors/x509/a.pem", "vectors/cryptography_vectors/x509/b.der", "vectors/setup.py",
		"third_party/wycheproof_testvectors/ecdh.json", "tools/vectors/generate.py", "tools/vectors/rsa.py",
		"server/src/main/java/org/es/search/vectors/Knn.java", "lib/vectors/store.go", "lib/vectors/store_test.go"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for rel, want := range map[string]bool{"vectors/cryptography_vectors/x509/a.pem": true, "vectors/setup.py": true,
		"third_party/wycheproof_testvectors/ecdh.json": true, "tools/vectors/rsa.py": true,
		"server/src/main/java/org/es/search/vectors/Knn.java": false, "lib/vectors/store.go": false, "lib/vectors/store_test.go": true,
		"test/x.go": true, "main.go": false} {
		if got := IsTestPathIn(root, rel); got != want {
			t.Errorf("%s: %v, want %v", rel, got, want)
		}
	}
}
