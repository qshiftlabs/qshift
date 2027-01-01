package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/probe/sshprobe"
	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
	"github.com/qshiftlabs/qshift/internal/report/jsonout"
	"github.com/qshiftlabs/qshift/internal/report/markdown"
	"github.com/qshiftlabs/qshift/internal/report/sarif"
	"github.com/qshiftlabs/qshift/internal/report/text"
	"github.com/qshiftlabs/qshift/internal/rules"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func schema(t *testing.T, version string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	files, err := filepath.Glob("testdata/schema/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("schema files: %v", err)
	}
	for _, f := range files {
		r, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(r)
		r.Close()
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if err := c.AddResource("http://cyclonedx.org/schema/"+filepath.Base(f), doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("http://cyclonedx.org/schema/bom-" + version + ".schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sample() *model.ScanResult {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	cert := &model.CertInfo{Subject: "api.example", Issuer: "Example CA", NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		KeyAlg: "RSA", KeyBits: 2048, SigAlg: "SHA1-RSA", Fingerprint: strings.Repeat("ab", 32)}
	return &model.ScanResult{
		Tool: "qshift", Version: "test", Root: "/src/app", FilesScanned: 3, StartedAt: now, FinishedAt: now,
		Findings: []model.Finding{
			{RuleID: "py-rsa", Kind: model.KindSource, Location: model.Location{Path: "a.py", Line: 3, Column: 5}, Algorithm: "RSA", Primitive: "signature", KeySize: 2048, Level: model.LevelCritical},
			{RuleID: "py-rsa", Kind: model.KindSource, Location: model.Location{Path: "b.py", Line: 9}, Algorithm: "RSA", Primitive: "signature", KeySize: 2048, Level: model.LevelCritical},
			{RuleID: "py-md5", Kind: model.KindSource, Location: model.Location{Path: "c.py", Line: 1}, Algorithm: "MD5", Primitive: "hash", Level: model.LevelHigh, Suppressed: true},
			{RuleID: "js-des", Kind: model.KindSource, Location: model.Location{Path: "d.js", Line: 2}, Algorithm: "DES/3DES/RC4", Primitive: "cipher", Level: model.LevelHigh},
			{RuleID: "go-mlkem", Kind: model.KindSource, Location: model.Location{Path: "e.go", Line: 4}, Algorithm: "ML-KEM-1024", Primitive: "kem", Level: model.LevelOK},
			{RuleID: "cs-tls10", Kind: model.KindSource, Location: model.Location{Path: "f.cs", Line: 7}, Algorithm: "TLS 1.0/1.1", Primitive: "protocol", Level: model.LevelHigh},
			{RuleID: "cert-key-rsa", Kind: model.KindCertificate, Location: model.Location{Path: "certs/api.crt", Line: 1}, Algorithm: "RSA", KeySize: 2048, Primitive: "signature", Level: model.LevelCritical, Cert: cert},
			{RuleID: "cert-sig-weak-hash", Kind: model.KindCertificate, Location: model.Location{Path: "certs/api.crt", Line: 1}, Algorithm: "SHA1-RSA", Primitive: "signature", Level: model.LevelHigh, Cert: cert},
			{RuleID: "key-private-in-repo", Kind: model.KindCertificate, Location: model.Location{Path: "certs/api.key", Line: 1}, Algorithm: "RSA", Level: model.LevelHigh},
			{RuleID: "tls-no-pq-kex", Kind: model.KindEndpoint, Location: model.Location{Endpoint: "tls://h:443"}, Algorithm: "x25519", Level: model.LevelCritical},
			{RuleID: "dep-maven-bouncycastle", Kind: model.KindDependency, Location: model.Location{Path: "pom.xml", Line: 9}, Algorithm: "org.bouncycastle:bcprov-jdk18on 1.78.1", Primitive: "library", Level: model.LevelMedium,
				Package: &model.PackageInfo{Ecosystem: "maven", Name: "org.bouncycastle:bcprov-jdk18on", Version: "1.78.1", Exact: true, PURL: "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1"}},
			{RuleID: "dep-pypi-cryptography", Kind: model.KindDependency, Location: model.Location{Path: "requirements.txt", Line: 2}, Algorithm: "cryptography >=42", Primitive: "library", Level: model.LevelMedium,
				Package: &model.PackageInfo{Ecosystem: "pypi", Name: "cryptography", Version: ">=42", PURL: "pkg:pypi/cryptography"}},
		},
		Endpoints: []any{
			&tlsprobe.Result{Address: "h:443", Versions: []string{"TLS 1.2", "TLS 1.3"}, Groups: []tlsprobe.GroupInfo{
				{ID: 0x11ec, Name: "X25519MLKEM768", Kind: tlsprobe.KindHybrid}, {ID: 0x001d, Name: "x25519", Kind: tlsprobe.KindClassic}}},
			&sshprobe.Result{Address: "h:22", Banner: "SSH-2.0-OpenSSH_10.0", Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"},
				HostKeys: []string{"ssh-ed25519"}, Ciphers: []string{"aes256-gcm@openssh.com", "aes256-ctr"}, MACs: []string{"hmac-sha2-256-etm@openssh.com"}},
		},
	}
}

type outComp struct {
	BOMRef string `json:"bom-ref"`
	Name   string `json:"name"`
	Crypto struct {
		AssetType string `json:"assetType"`
		Algorithm *struct {
			Primitive string `json:"primitive"`
			Level     *int   `json:"nistQuantumSecurityLevel"`
		} `json:"algorithmProperties"`
		Cert *struct {
			SignatureRef string `json:"signatureAlgorithmRef"`
			PublicKeyRef string `json:"subjectPublicKeyRef"`
		} `json:"certificateProperties"`
		Protocol *struct {
			CryptoRef []string `json:"cryptoRefArray"`
		} `json:"protocolProperties"`
	} `json:"cryptoProperties"`
	Evidence struct {
		Occurrences []struct {
			Location string `json:"location"`
			Line     int    `json:"line"`
		} `json:"occurrences"`
	} `json:"evidence"`
	Properties []struct{ Name, Value string } `json:"properties"`
}

func prop(c outComp, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func TestSchemaValid(t *testing.T) {
	for _, v := range Versions {
		t.Run(v, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Write(&buf, sample(), v, Subject{}); err != nil {
				t.Fatal(err)
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema(t, v).Validate(doc); err != nil {
				t.Fatalf("not valid CycloneDX %s: %v\n%s", v, err, buf.String())
			}
		})
	}
}

func TestContent(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample(), "1.6", Subject{}); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Components []outComp `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	byName := map[string]outComp{}
	refs := map[string]bool{}
	for _, c := range out.Components {
		if _, dup := byName[c.Name]; dup && c.Crypto.AssetType == "algorithm" {
			t.Errorf("algorithm %s listed twice", c.Name)
		}
		byName[c.Name] = c
		refs[c.BOMRef] = true
	}

	rsa := byName["RSA-2048"]
	//a.py, b.py, certs/api.crt; the private key finding is about storage, not a use
	if n := len(rsa.Evidence.Occurrences); n != 3 {
		t.Errorf("RSA-2048 occurrences %d: %+v", n, rsa.Evidence.Occurrences)
	}
	if rsa.Crypto.Algorithm.Level == nil || *rsa.Crypto.Algorithm.Level != 0 {
		t.Errorf("RSA quantum level %v", rsa.Crypto.Algorithm.Level)
	}
	if kem := byName["ML-KEM-1024"]; kem.Crypto.Algorithm.Level == nil || *kem.Crypto.Algorithm.Level != 5 {
		t.Errorf("ML-KEM-1024 level %+v", kem.Crypto.Algorithm)
	}
	if p := byName["DES/3DES/RC4"].Crypto.Algorithm.Primitive; p != "other" {
		t.Errorf("mixed cipher primitive %q", p)
	}
	if _, ok := byName["MD5"]; !ok {
		t.Error("suppressed findings are still crypto in use and belong in the inventory")
	}

	cert := byName["api.example"]
	if cert.Crypto.AssetType != "certificate" || !refs[cert.Crypto.Cert.SignatureRef] || !refs[cert.Crypto.Cert.PublicKeyRef] {
		t.Errorf("certificate %+v", cert.Crypto)
	}
	if cert.Crypto.Cert.PublicKeyRef != rsa.BOMRef {
		t.Errorf("certificate key ref %s, want %s", cert.Crypto.Cert.PublicKeyRef, rsa.BOMRef)
	}

	tls13 := byName["TLS 1.3"]
	if tls13.Crypto.Protocol == nil || len(tls13.Crypto.Protocol.CryptoRef) != 2 {
		t.Errorf("TLS 1.3 %+v", tls13.Crypto.Protocol)
	}
	for _, r := range tls13.Crypto.Protocol.CryptoRef {
		if !refs[r] {
			t.Errorf("dangling ref %s", r)
		}
	}
	if byName["X25519MLKEM768"].Crypto.Algorithm.Primitive != "combiner" || byName["mlkem768x25519-sha256"].Crypto.Algorithm.Primitive != "combiner" {
		t.Error("hybrid TLS group and SSH kex should be combiners")
	}
	if byName["x25519"].Crypto.Algorithm.Primitive != "key-agree" || byName["curve25519-sha256"].Crypto.Algorithm.Primitive != "key-agree" {
		t.Error("classic key exchange should stay key-agree")
	}
	if _, ok := byName["ext-info-s"]; ok {
		t.Error("SSH extension markers are not algorithms")
	}
	if _, ok := byName["x25519"]; !ok {
		t.Error("TLS groups from the probe are missing")
	}
	if ssh := byName["SSH 2.0"]; ssh.Crypto.Protocol == nil || len(ssh.Crypto.Protocol.CryptoRef) != 6 {
		t.Errorf("SSH protocol %+v", ssh.Crypto.Protocol)
	}
	if lvl := prop(byName["x25519"], "qshift:level"); lvl != "critical" {
		t.Errorf("endpoint finding should grade the group it names, got %q", lvl)
	}
	if lvl := prop(rsa, "qshift:level"); lvl != "critical" {
		t.Errorf("RSA-2048 level %q", lvl)
	}
	if n := len(byName["SHA1withRSA"].Evidence.Occurrences); n != 1 {
		t.Errorf("certificate signature occurrences %d", n)
	}
	if byName["TLS 1.0/1.1"].Crypto.AssetType != "protocol" {
		t.Error("protocol findings should be protocol components")
	}

	var libs map[string]map[string]any
	var raw struct {
		Components []map[string]any `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	libs = map[string]map[string]any{}
	for _, c := range raw.Components {
		if c["type"] == "library" {
			libs[c["name"].(string)] = c
		}
	}
	bc := libs["bcprov-jdk18on"]
	if bc == nil || bc["group"] != "org.bouncycastle" || bc["version"] != "1.78.1" || bc["purl"] != "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1" {
		t.Errorf("maven library %+v", bc)
	}
	if lvl := prop(byName["bcprov-jdk18on"], "qshift:level"); lvl != "medium" {
		t.Errorf("library level %q", lvl)
	}
	cr := libs["cryptography"]
	if cr == nil || cr["version"] != nil || prop(byName["cryptography"], "qshift:version-range") != ">=42" {
		t.Errorf("range library %+v", cr)
	}
	if last := raw.Components[len(raw.Components)-1]; last["type"] != "library" {
		t.Errorf("libraries should come last, got %v", last["name"])
	}
	if _, ok := byName["cryptography >=42"]; ok {
		t.Error("a dependency must not become an algorithm component")
	}
}

func TestBadVersion(t *testing.T) {
	if err := Write(&bytes.Buffer{}, sample(), "1.5", Subject{}); err == nil {
		t.Error("want an error for 1.5")
	}
}

func TestFamilies17(t *testing.T) {
	for _, c := range []struct{ name, prim, family, curve string }{
		{"RSA-2048", "signature", "RSASSA-PKCS1", ""},
		{"RSA-2048", "pke", "RSAES-PKCS1", ""},
		{"RSA-3072", "other", "", ""},
		{"RSA-PSS", "signature", "RSASSA-PSS", ""},
		{"ECDSA P-256", "signature", "ECDSA", "secg/secp256r1"},
		{"ecdsa-sha2-nistp384", "signature", "ECDSA", "secg/secp384r1"},
		{"x25519", "key-agree", "ECDH", "other/Curve25519"},
		{"Ed25519", "signature", "EdDSA", "other/Ed25519"},
		{"X25519MLKEM768", "combiner", "ML-KEM", ""},
		{"SecP384r1MLKEM1024", "combiner", "ML-KEM", ""},
		{"mlkem768x25519-sha256", "combiner", "ML-KEM", ""},
		{"ML-KEM-1024", "kem", "ML-KEM", ""},
		{"ML-DSA-87", "signature", "ML-DSA", ""},
		{"SLH-DSA-SHA2-256s", "signature", "SLH-DSA", ""},
		{"ffdhe2048", "key-agree", "FFDH", ""},
		{"DSA-1024", "signature", "DSA", ""},
		{"AES-256-GCM", "ae", "AES", ""},
		{"DES", "block-cipher", "DES", ""},
		{"3DES", "block-cipher", "3DES", ""},
		{"SHA-1", "hash", "SHA-1", ""},
		{"SHA-384", "hash", "SHA-2", ""},
		{"SHA3-256", "hash", "SHA-3", ""},
		{"MD5", "hash", "MD5", ""},
		{"BLS12-381", "signature", "BLS", ""},
	} {
		if f := familyOf(c.name, c.prim); f != c.family {
			t.Errorf("family %s: %q, want %q", c.name, f, c.family)
		}
		if e := ellipticCurveOf(c.name); e != c.curve {
			t.Errorf("curve %s: %q, want %q", c.name, e, c.curve)
		}
	}
	var buf bytes.Buffer
	if err := Write(&buf, sample(), "1.7", Subject{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"algorithmFamily": "RSASSA-PKCS1"`, `"algorithmFamily": "ML-KEM"`} {
		if !bytes.Contains(buf.Bytes(), []byte(want)) {
			t.Errorf("1.7 CBOM lacks %s", want)
		}
	}
	if bytes.Contains(buf.Bytes(), []byte(`"curve":`)) {
		t.Error("1.7 CBOM still has the deprecated curve field")
	}
	buf.Reset()
	if err := Write(&buf, sample(), "1.6", Subject{}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte(`algorithmFamily`)) {
		t.Error("1.6 CBOM has 1.7 fields")
	}
}

func TestCipherSuites(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{`ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:AES256-SHA;`, []string{"ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "AES256-SHA"}},
		{`SSLCipherSuite HIGH:!aNULL:+RC4-SHA:!DES-CBC3-SHA`, []string{"RC4-SHA"}},
		{`		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,`, []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
		{`int ok = SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA:AES128-SHA");`, []string{"DES-CBC3-SHA", "AES128-SHA"}},
		{`CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_AES_1...`, []string{"TLS_RSA_WITH_RC4_128_SHA"}},
	}
	for _, c := range cases {
		if got := suiteNames(c.line); strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("suiteNames(%q) = %v, want %v", c.line, got, c.want)
		}
	}
	res := &model.ScanResult{Tool: "qshift", Version: "test", Findings: []model.Finding{
		{RuleID: "conf-tls-weak-cipher", Kind: model.KindSource, Location: model.Location{Path: "nginx.conf", Line: 21}, Algorithm: "3DES", Primitive: "block-cipher", Level: model.LevelHigh,
			Snippet: `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;`},
		{RuleID: "go-tls-weak-suite", Kind: model.KindSource, Location: model.Location{Path: "main.go", Line: 13}, Algorithm: "3DES", Primitive: "block-cipher", Level: model.LevelHigh,
			Snippet: `tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,`},
	}}
	for _, v := range Versions {
		var buf bytes.Buffer
		if err := Write(&buf, res, v, Subject{}); err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema(t, v).Validate(doc); err != nil {
			t.Fatalf("not valid CycloneDX %s: %v\n%s", v, err, buf.String())
		}
		out := buf.String()
		for _, want := range []string{`"name": "DES-CBC3-SHA"`, `"name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"`, `"location": "nginx.conf"`} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: CBOM lacks %s", v, want)
			}
		}
	}
}

func TestKexNames(t *testing.T) {
	cases := []struct {
		line string
		want string
	}{
		{"KexAlgorithms diffie-hellman-group14-sha1,curve25519-sha256", "DH-2048 X25519"},
		{"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256@libssh.org", "mlkem768x25519 sntrup761x25519 X25519"},
		{"        ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", "X25519MLKEM768 X25519 ECDH P-256"},
		{"Groups = SecP384r1MLKEM1024:X25519MLKEM768:secp384r1", "SecP384r1MLKEM1024 X25519MLKEM768 ECDH P-384"},
		{"\tok := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}", "X25519MLKEM768 X25519 ECDH P-256"},
		{"    ike=3des-sha1-modp1024!", "DH-1024"},
		{"        proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024 # modp2048", "ECDH P-384"},
		{"                esp_proposals = chacha20poly1305-x25519", "X25519"},
	}
	for _, c := range cases {
		var got []string
		for _, a := range kexNames(c.line) {
			n := a.name
			if a.bits > 0 {
				n = fmt.Sprintf("%s-%d", n, a.bits)
			}
			got = append(got, n)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("kexNames(%q) = %v, want %s", c.line, got, c.want)
		}
	}
	res := &model.ScanResult{Tool: "qshift", Version: "test", Findings: []model.Finding{
		{RuleID: "conf-ssh-kex-no-pq", Kind: model.KindSource, Location: model.Location{Path: "sshd_config", Line: 9}, Algorithm: "classic key exchange only", Primitive: "key-agreement", Level: model.LevelCritical,
			Snippet: "KexAlgorithms diffie-hellman-group14-sha1,curve25519-sha256"},
		{RuleID: "conf-tls-old", Kind: model.KindSource, Location: model.Location{Path: "nginx.conf", Line: 20}, Algorithm: "TLS 1.0, TLS 1.1", Primitive: "protocol", Level: model.LevelHigh,
			Snippet: "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;"},
	}}
	for _, v := range Versions {
		var buf bytes.Buffer
		if err := Write(&buf, res, v, Subject{}); err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema(t, v).Validate(doc); err != nil {
			t.Fatalf("not valid CycloneDX %s: %v", v, err)
		}
		out := buf.String()
		for _, want := range []string{`"name": "X25519"`, `"name": "DH-2048"`, `"name": "TLS 1.0"`, `"name": "TLS 1.1"`} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: CBOM lacks %s", v, want)
			}
		}
	}
}

func TestSigName(t *testing.T) {
	for in, want := range map[string]string{
		"SHA1-RSA": "SHA1withRSA", "SHA256-RSAPSS": "SHA256withRSA/PSS", "ECDSA-SHA384": "SHA384withECDSA",
		"DSA-SHA1": "SHA1withDSA", "MD5-RSA": "MD5withRSA", "Ed25519": "Ed25519", "ML-DSA-87": "ML-DSA-87",
	} {
		if got := sigName(in); got != want {
			t.Errorf("sigName(%q) = %q, want %q", in, got, want)
		}
	}
}

// withInventory is sample() plus what inventory rules list: AES, SHA-2, TLS 1.3 and a suite list
func withInventory() *model.ScanResult {
	res := sample()
	res.Inventory = []model.Finding{
		{RuleID: "inv-py-aes", Kind: model.KindSource, Location: model.Location{Path: "g.py", Line: 4}, Algorithm: "AES-256-GCM", Primitive: "block-cipher", Level: model.LevelOK},
		{RuleID: "inv-py-hashlib", Kind: model.KindSource, Location: model.Location{Path: "g.py", Line: 5}, Algorithm: "SHA-256", Primitive: "hash", Level: model.LevelOK},
		{RuleID: "inv-conf-tls", Kind: model.KindConfig, Location: model.Location{Path: "nginx.conf", Line: 2}, Algorithm: "TLS 1.3", Primitive: "protocol", Level: model.LevelOK},
		{RuleID: "inv-conf-tls-suites", Kind: model.KindConfig, Location: model.Location{Path: "nginx.conf", Line: 3}, Algorithm: suitesName, Primitive: "protocol", Level: model.LevelOK,
			Snippet: "ssl_ciphers TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256;"},
		//an algorithm a finding names too: one component, the finding's level
		{RuleID: "inv-test", Kind: model.KindSource, Location: model.Location{Path: "h.py", Line: 2}, Algorithm: "RSA", Primitive: "signature", KeySize: 2048, Level: model.LevelOK},
	}
	return res
}

func TestInventory(t *testing.T) {
	comps := func(res *model.ScanResult) map[string]outComp {
		var buf bytes.Buffer
		if err := Write(&buf, res, "1.6", Subject{}); err != nil {
			t.Fatal(err)
		}
		var out struct {
			Components []outComp `json:"components"`
		}
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		m := map[string]outComp{}
		for _, c := range out.Components {
			m[c.BOMRef] = c
		}
		return m
	}
	plain, listed := comps(sample()), comps(withInventory())
	for _, ref := range []string{"crypto/algorithm/aes-256-gcm", "crypto/algorithm/sha-256", "crypto/protocol/tls-cipher-suites/nginx.conf-3"} {
		c, ok := listed[ref]
		switch {
		case !ok:
			t.Errorf("inventory: no %s", ref)
		case prop(c, "qshift:level") != "":
			t.Errorf("%s: inventory has a level %s", ref, prop(c, "qshift:level"))
		case !strings.HasPrefix(prop(c, "qshift:rules"), "inv-"):
			t.Errorf("%s: rules %q", ref, prop(c, "qshift:rules"))
		}
		//--cbom-findings-only leaves Inventory empty: the CBOM of today
		if _, ok := plain[ref]; ok {
			t.Errorf("findings only: %s listed", ref)
		}
	}
	//every component of the findings stays as it was; one the inventory also names only gains the place
	for ref, c := range plain {
		l := listed[ref]
		if prop(l, "qshift:level") != prop(c, "qshift:level") || len(l.Evidence.Occurrences) < len(c.Evidence.Occurrences) {
			t.Errorf("%s changed: level %s/%s", ref, prop(c, "qshift:level"), prop(l, "qshift:level"))
		}
	}
	if tls := listed["crypto/protocol/tls-1.3"]; len(tls.Evidence.Occurrences) != 2 || tls.Evidence.Occurrences[1].Location != "nginx.conf" {
		t.Errorf("TLS 1.3 of a server and a config: %+v", tls.Evidence.Occurrences)
	}
	if rsa := listed["crypto/algorithm/rsa-2048"]; prop(rsa, "qshift:level") != "critical" || len(rsa.Evidence.Occurrences) != len(plain["crypto/algorithm/rsa-2048"].Evidence.Occurrences)+1 {
		t.Errorf("RSA-2048 with an inventory place: level %s, %d places", prop(rsa, "qshift:level"), len(rsa.Evidence.Occurrences))
	}
	var buf bytes.Buffer
	if err := Write(&buf, withInventory(), "1.6", Subject{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"name": "TLS_AES_256_GCM_SHA384"`) || !strings.Contains(buf.String(), `"name": "ECDHE-RSA-AES128-GCM-SHA256"`) {
		t.Errorf("suite list:\n%s", buf.String())
	}
	for _, v := range Versions {
		var buf bytes.Buffer
		if err := Write(&buf, withInventory(), v, Subject{}); err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema(t, v).Validate(doc); err != nil {
			t.Fatalf("not valid CycloneDX %s: %v", v, err)
		}
	}
}

// only the CBOM shows the inventory: every other output is the same with it
func TestInventoryOnlyInCBOM(t *testing.T) {
	rs, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]func(io.Writer, *model.ScanResult) error{
		"json":     jsonout.Write,
		"text":     text.Write,
		"sarif":    func(w io.Writer, r *model.ScanResult) error { return sarif.Write(w, r, set) },
		"markdown": func(w io.Writer, r *model.ScanResult) error { return markdown.Write(w, r, markdown.Options{}) },
	}
	for name, write := range outputs {
		var a, b bytes.Buffer
		if err := write(&a, sample()); err != nil {
			t.Fatal(err)
		}
		if err := write(&b, withInventory()); err != nil {
			t.Fatal(err)
		}
		if a.String() != b.String() {
			t.Errorf("%s differs with the inventory", name)
		}
		if strings.Contains(b.String(), "inv-") || strings.Contains(b.String(), "AES-256-GCM") {
			t.Errorf("%s shows the inventory", name)
		}
	}
}

func TestDefaultNoteNotInCBOM(t *testing.T) {
	note := model.Finding{RuleID: "go-tls-hybrid-default", Kind: model.KindConfig, Location: model.Location{Path: "go.mod", Line: 3},
		Algorithm: "X25519MLKEM768", Primitive: "key-agreement", Level: model.LevelInfo, Via: "Go crypto/tls default (go 1.26 in go.mod)"}
	noise := model.Finding{RuleID: "go-libp2p-noise", Kind: model.KindSource, Location: model.Location{Path: "p2p.go", Line: 7},
		Algorithm: "X25519 (libp2p Noise)", Primitive: "key-agreement", Level: model.LevelCritical, Via: "go-libp2p Noise"}
	res := sample()
	res.Findings = []model.Finding{note, noise}
	var buf bytes.Buffer
	if err := Write(&buf, res, "1.6", Subject{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "X25519MLKEM768") && strings.Contains(out, "go.mod") {
		t.Error("default note listed as a crypto asset")
	}
	if !strings.Contains(out, "p2p.go") {
		t.Error("Noise finding missing")
	}
}

func TestSubjectAndPhase(t *testing.T) {
	var out struct {
		Metadata struct {
			Lifecycles []lifecycle
			Component  component
		}
	}
	read := func(res *model.ScanResult, about Subject) {
		t.Helper()
		var buf bytes.Buffer
		if err := Write(&buf, res, "1.7", about); err != nil {
			t.Fatal(err)
		}
		out.Metadata.Lifecycles, out.Metadata.Component = nil, component{}
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	code := &model.ScanResult{Tool: "qshift", Root: "/src/app", FilesScanned: 3}
	read(code, Subject{Type: "product", ID: "pkg:github/acme/app@1.2", Name: "Acme App", Version: "1.2"})
	c := out.Metadata.Component
	if len(out.Metadata.Lifecycles) != 1 || out.Metadata.Lifecycles[0].Phase != "pre-build" || c.Name != "Acme App" || c.Version != "1.2" || c.PURL != "pkg:github/acme/app@1.2" ||
		len(c.Properties) != 1 || c.Properties[0] != (property{"pkic:profile:subjectType", "product"}) {
		t.Errorf("product: %+v", out.Metadata)
	}
	read(code, Subject{Type: "service", ID: "tag:acme.com,2027:app"})
	if c := out.Metadata.Component; c.Name != "app" || c.PURL != "" || c.BOMRef != "tag:acme.com,2027:app" ||
		len(c.Properties) != 2 || c.Properties[1] != (property{"pkic:profile:subjectIdentifier", "tag:acme.com,2027:app"}) {
		t.Errorf("service: %+v", c)
	}
	read(code, Subject{Image: true})
	if out.Metadata.Lifecycles[0].Phase != "post-build" || out.Metadata.Component.Name != "app" {
		t.Errorf("image: %+v", out.Metadata)
	}
	read(&model.ScanResult{Tool: "qshift", Endpoints: []any{struct{}{}}}, Subject{})
	if len(out.Metadata.Lifecycles) != 1 || out.Metadata.Lifecycles[0].Phase != "discovery" {
		t.Errorf("servers: %+v", out.Metadata.Lifecycles)
	}
	for _, s := range []Subject{{ID: "pkg:x"}, {Type: "thing"}, {Type: "product", ID: "tag:x"}, {Type: "system", ID: "pkg:x"}} {
		if s.Check() == nil {
			t.Errorf("%+v: no error", s)
		}
	}
}

func TestProtoVersion(t *testing.T) {
	for name, want := range map[string]string{"TLS 1.3": "1.3", "TLS 1.2 only": "1.2", "TLS 1.0": "1.0", "SSLv3": "3", "SSH 2.0": "2.0", "SSH 1": "1",
		"TLS 1.0/1.1": "", "TLS": "", "TLS cipher suites": "", "weak legacy crypto (GODEBUG)": "", "any key size (security level 0)": ""} {
		if got := protoVersion(name); got != want {
			t.Errorf("%s: version %q, want %q", name, got, want)
		}
	}
}

func TestHybridParts(t *testing.T) {
	at := func(rule, alg, prim string, line int, level model.Level) model.Finding {
		return model.Finding{RuleID: rule, Kind: model.KindSource, Location: model.Location{Path: "a.go", Line: line}, Algorithm: alg, Primitive: prim, Level: level}
	}
	res := sample()
	res.Findings = append(res.Findings,
		at("x", "SecP384r1MLKEM1024", "kem", 1, model.LevelOK),
		at("x", "SecP256r1MLKEM768", "key-agreement", 2, model.LevelMedium),
		at("x", "X448MLKEM1024", "kem", 3, model.LevelMedium),
		at("x", "ML-DSA-87+Ed448 or ML-KEM-1024+X448 (OpenPGP)", "kem", 4, model.LevelOK),
		at("x", "TLS 1.3", "protocol", 5, model.LevelOK))
	for _, v := range Versions {
		var buf bytes.Buffer
		if err := Write(&buf, res, v, Subject{Type: "deployment", ID: "tag:acme.com,2027:web"}); err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema(t, v).Validate(doc); err != nil {
			t.Fatalf("not valid CycloneDX %s: %v", v, err)
		}
		var out struct {
			Components   []outComp
			Dependencies []dependency
		}
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		name, comp := map[string]string{}, map[string]outComp{}
		for _, c := range out.Components {
			name[c.BOMRef], comp[c.Name] = c.Name, c
		}
		got := map[string]string{}
		for _, d := range out.Dependencies {
			var parts []string
			for _, r := range d.DependsOn {
				parts = append(parts, name[r])
			}
			got[name[d.Ref]] = strings.Join(parts, " + ")
		}
		want := map[string]string{
			"X25519MLKEM768":        "ML-KEM-768 + x25519",
			"mlkem768x25519-sha256": "ML-KEM-768 + x25519",
			"SecP384r1MLKEM1024":    "ML-KEM-1024 + ECDH P-384",
			"SecP256r1MLKEM768":     "ML-KEM-768 + ECDH P-256",
			"X448MLKEM1024":         "ML-KEM-1024 + X448",
		}
		if len(got) != len(want) {
			t.Errorf("%s: hybrids %v", v, got)
		}
		for h, parts := range want {
			if got[h] != parts {
				t.Errorf("%s: %s combines %q, want %q", v, h, got[h], parts)
			}
		}
		//a part the scan found itself keeps its own places and level, an added one has the hybrid's place and none
		if l := prop(comp["x25519"], "qshift:level"); l != "critical" {
			t.Errorf("x25519 level %q", l)
		}
		if c := comp["ML-KEM-1024"]; len(c.Evidence.Occurrences) != 1 || c.Evidence.Occurrences[0].Location != "e.go" {
			t.Errorf("ML-KEM-1024 places %+v", c.Evidence.Occurrences)
		}
		if c := comp["ECDH P-384"]; prop(c, "qshift:level") != "" || len(c.Evidence.Occurrences) != 1 || c.Evidence.Occurrences[0].Line != 1 {
			t.Errorf("added part %+v", c)
		}
	}
}

func TestTLSServerLinks(t *testing.T) {
	yes, no := true, false
	leaf := model.CertInfo{Subject: "h", Issuer: "CA", KeyAlg: "ECDSA P-256", SigAlg: "ECDSA-SHA384", Fingerprint: strings.Repeat("cd", 32)}
	ca := model.CertInfo{Subject: "CA", Issuer: "Root", KeyAlg: "RSA", KeyBits: 4096, SigAlg: "SHA256-RSA", Fingerprint: strings.Repeat("ef", 32)}
	groups := []tlsprobe.GroupInfo{{ID: 0x001d, Name: "x25519", Kind: tlsprobe.KindClassic}}
	both := []string{"TLS 1.2", "TLS 1.3"}
	for _, c := range []struct {
		name         string
		r            tlsprobe.Result
		tls12, tls13 string
	}{
		{"13 with AES-128 by default", tlsprobe.Result{Versions: both, Groups: groups, AES256: &yes, ChainVersion: "TLS 1.3", ChainCipher: "TLS_AES_128_GCM_SHA256", Chain: []model.CertInfo{leaf, ca}},
			"", "x25519, h, AES-256-GCM, AES-128-GCM | TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256"},
		{"no AES-256", tlsprobe.Result{Versions: both, Groups: groups, AES256: &no, ChainVersion: "TLS 1.3", ChainCipher: "TLS_CHACHA20_POLY1305_SHA256", Chain: []model.CertInfo{leaf}},
			"", "x25519, h, ChaCha20-Poly1305 | TLS_CHACHA20_POLY1305_SHA256"},
		{"12 only", tlsprobe.Result{Versions: both[:1], ChainVersion: "TLS 1.2", ChainCipher: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", Chain: []model.CertInfo{leaf}},
			"h, AES-256-CBC | TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", ""},
		{"certificate not read", tlsprobe.Result{Versions: both, Groups: groups}, "", "x25519"},
	} {
		c.r.Address = "h:443"
		for _, v := range Versions {
			var buf bytes.Buffer
			if err := Write(&buf, &model.ScanResult{Tool: "qshift", Endpoints: []any{&c.r}}, v, Subject{}); err != nil {
				t.Fatal(err)
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema(t, v).Validate(doc); err != nil {
				t.Fatalf("%s: not valid CycloneDX %s: %v", c.name, v, err)
			}
			var out bom
			if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			name, got := map[string]string{}, map[string]string{}
			for _, x := range out.Components {
				name[x.BOMRef] = x.Name
			}
			for _, x := range out.Components {
				if x.Crypto.Protocol == nil {
					continue
				}
				var refs, suites []string
				for _, r := range x.Crypto.Protocol.CryptoRef {
					refs = append(refs, name[r])
				}
				for _, s := range x.Crypto.Protocol.CipherSuites {
					suites = append(suites, s.Name)
				}
				got[x.Name] = strings.Join(refs, ", ")
				if len(suites) > 0 {
					got[x.Name] += " | " + strings.Join(suites, " ")
				}
			}
			if got["TLS 1.2"] != c.tls12 || got["TLS 1.3"] != c.tls13 {
				t.Errorf("%s (%s): %q", c.name, v, got)
			}
		}
	}
}
