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
		"kem/hybrid/ckem.go":      "package hybrid\n// X25519 plus ML-KEM-768\nvar p = ecdh.P256()\n",
		"kem/hybrid/classic.go":   "package hybrid\nvar p = ecdh.P256()\n",
		"signers/CompositeGen.cs": "// composite ML-DSA with RSA\nvar g = new RsaKeyPairGenerator();\n",
		"auth/keys.go":            "package auth\n// ML-KEM soon\nvar k, _ = rsa.GenerateKey(r, 2048)\n",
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
		"kem/hybrid/classic.go": model.LevelInfo,
		//no post-quantum algorithm in the folder, or no hybrid in the path
		"kem/other/hybridless.go": model.LevelCritical, "auth/keys.go": model.LevelCritical,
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
		"vectors/cryptography_vectors/x509/a.pem": true, "wycheproof/testvectors_v1/x.json": true, "src/vectorstore/db.go": false,
		"fuzz/fuzz_targets/x.rs": true, "rust/protocol/fuzz/corpus/seed": true, "oss-fuzz/build.sh": true, "src/fuzzy/match.go": false,
	} {
		if got := IsTestPath(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}
