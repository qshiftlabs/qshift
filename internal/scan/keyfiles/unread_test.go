package keyfiles

import (
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// certificates and keys Go does not parse are graded too
func TestKeysGoCannotRead(t *testing.T) {
	for name, want := range map[string]struct {
		rule, alg string
		bits      int
		level     model.Level
	}{
		"secp256k1.crt":  {"key-ecc", "ECDSA secp256k1", 0, "critical"},
		"brainpool.crt":  {"key-ecc", "ECDSA brainpoolP256r1", 0, "critical"},
		"brainpool.der":  {"key-ecc", "ECDSA brainpoolP256r1", 0, "critical"},
		"pss1024.crt":    {"key-rsa", "RSA", 1024, "high"},
		"pss1024.csr":    {"key-rsa", "RSA", 1024, "high"},
		"pss1024.pub":    {"key-rsa", "RSA", 1024, "high"},
		"ed448.crt":      {"key-ecc", "Ed448", 0, "critical"},
		"x448.pub":       {"key-ecc", "X448", 0, "critical"},
		"dh1024.pem":     {"key-dh-params", "DH", 1024, "high"},
		"dh2048.pem":     {"key-dh-params", "DH", 2048, "info"},
		"trusted.crt":    {"cert-key-rsa", "RSA", 1024, "high"},
		"unreadable.crt": {"cert-unreadable", "unknown", 0, "info"},
	} {
		content, err := os.ReadFile(filepath.Join("testdata", "unread", name))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		var all []string
		for _, f := range File(name, content, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
			all = append(all, f.RuleID+" "+f.Algorithm+" "+string(f.Level))
			found = found || f.RuleID == want.rule && f.Algorithm == want.alg && f.KeySize == want.bits && f.Level == want.level
		}
		if !found {
			t.Errorf("%s: got %s, want %+v", name, strings.Join(all, ", "), want)
		}
	}
}

// certificates and keys among other text are found, at their own line
func TestKeysInOtherFiles(t *testing.T) {
	cert, err := os.ReadFile(filepath.Join("testdata", "unread", "secp256k1.crt"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSpace(string(cert))
	second, err := os.ReadFile(filepath.Join("testdata", "unread", "brainpool.crt"))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.TrimSpace(string(second))
	indented := "    " + strings.ReplaceAll(text, "\n", "\n    ")
	written := strings.ReplaceAll(text, "\n", "\\n")
	b64 := base64.StdEncoding.EncodeToString(cert)
	block, _ := pem.Decode(cert)
	for _, c := range []struct {
		name, body string
		lines      []int
	}{
		{"cm.yaml", "kind: ConfigMap\ndata:\n  ca.crt: |\n" + indented + "\n", []int{4}},
		{"secret.yaml", "kind: Secret\ndata:\n  server.crt: " + b64 + "\n", []int{3}},
		{"hook.yaml", "webhooks:\n- clientConfig:\n    caBundle: \"" + b64 + "\"\n", []int{3}},
		{"kubeconfig.yml", "users:\n- user:\n    client-certificate-data: " + b64 + "\n", []int{3}},
		{"secret.json", "{\"kind\": \"Secret\",\n \"data\": {\"tls.crt\": \"" + b64 + "\"}}\n", []int{2}},
		{"account.json", "{\n \"cert\": \"" + written + "\\n\"\n}\n", []int{2}},
		{".env", "A=1\nCERT=\"" + written + "\"\n", []int{2}},
		{".env.production", "CERT=\"" + text + "\"\n", []int{1}},
		{"ca-bundle.txt", "the CA\n" + text + "\n", []int{2}},
		{"server.crt.old", text, []int{1}},
		{"a.cert", text, []int{1}},
		{"deploy-cert", text, []int{1}},
		{"a.der", string(block.Bytes), []int{1}},
		{"b.cert", string(block.Bytes), []int{1}},
		//a damaged block, and two without a line between them
		{"chain.pem", "-----BEGIN CERTIFICATE-----\nMII!!\n" + text + other + "\n", []int{3, 3 + strings.Count(text, "\n")}},
		{"rows.txt", "x = \"" + strings.ReplaceAll(text, "\n", "\\n\" +\n  \"") + "\";\n", []int{1}},
		{"rows2.txt", "x = '" + strings.ReplaceAll(text, "\n", "' .\n  '") + "';\n", []int{1}},
		{"rows3.txt", "x = \"" + strings.ReplaceAll(text, "\n", "\\n\\\n") + "\";\n", []int{1}},
		{"twice.yaml", "a: |\n" + indented + "\nb: |\n" + indented + "\nc: " + b64 + "\n", []int{2}},
		{"data_test.json", "{\"cert\": \"" + written + "\"}\n", nil},
		{"license-key-test.txt", text, nil},
		{"attest.txt", text, []int{1}},
		{"docs/api.txt", text, nil},
		{"openapi.yaml", "# the API\nopenapi: 3.0.0\nexample: |\n" + indented + "\n", nil},
		{"swagger.json", "{\n \"swagger\": \"2.0\", \"example\": \"" + written + "\"}\n", nil},
		{"notes.txt", "put -----BEGIN CERTIFICATE----- here\n", nil},
		{"values.yaml", "cert: |\n  -----BEGIN CERTIFICATE-----\n  ...\n  -----END CERTIFICATE-----\n", nil},
	} {
		if !Wanted(filepath.Base(c.name)) {
			t.Errorf("%s is not read", c.name)
			continue
		}
		var got []int
		for _, f := range File(c.name, []byte(c.body), time.Now()) {
			if f.RuleID == "key-ecc" {
				got = append(got, f.Location.Line)
			}
		}
		if !slices.Equal(got, c.lines) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.lines)
		}
	}
	for _, n := range []string{"monkey", "README.md", "package-lock.xml", "turkey", "main.go"} {
		if Wanted(n) {
			t.Errorf("%s is read", n)
		}
	}
}

func TestBundlesAndPGP(t *testing.T) {
	dir := t.TempDir()
	if exec.Command("openssl", "crl2pkcs7", "-nocrl", "-certfile", filepath.Join("testdata", "unread", "secp256k1.crt"), "-out", filepath.Join(dir, "a.p7b")).Run() == nil {
		content, _ := os.ReadFile(filepath.Join(dir, "a.p7b"))
		if fs := File("a.p7b", content, time.Now()); len(fs) != 1 || fs[0].RuleID != "key-ecc" {
			t.Errorf("p7b: %+v", fs)
		}
		b, _ := pem.Decode(content)
		if fs := File("a.p7b", b.Bytes, time.Now()); len(fs) != 1 {
			t.Errorf("p7b in DER: %+v", fs)
		}
	}
	//a version 4 RSA key with 2048 bits: packet head, version, time, algorithm, size
	packet := append([]byte{0x99, 0, 20, 4, 0, 0, 0, 0, 1, 8, 0}, make([]byte, 12)...)
	armor := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: x\n\n" + base64.StdEncoding.EncodeToString(packet) + "\n=AbCd\n-----END PGP PUBLIC KEY BLOCK-----\n"
	for name, body := range map[string]string{"k.asc": armor, "k.gpg": string(packet)} {
		if fs := File(name, []byte(body), time.Now()); len(fs) != 1 || fs[0].Algorithm != "RSA" || fs[0].KeySize != 2048 || fs[0].Level != model.LevelInfo {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	if fs := File("a.tar.asc", []byte("-----BEGIN PGP SIGNATURE-----\n\niQ==\n-----END PGP SIGNATURE-----\n"), time.Now()); len(fs) != 0 {
		t.Errorf("signature: %+v", fs)
	}
}
