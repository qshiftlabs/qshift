package keyfiles

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

func certPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "k.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pkcs8PEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// oidKeyPEM builds a PKCS#8 key Go cannot parse, with only its algorithm OID meaningful
func oidKeyPEM(t *testing.T, oid string) []byte {
	t.Helper()
	var o asn1.ObjectIdentifier
	for _, part := range strings.Split(oid, ".") {
		n, _ := strconv.Atoi(part)
		o = append(o, n)
	}
	der, err := asn1.Marshal(struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: o}, []byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// oidPublicPEM is a SubjectPublicKeyInfo with only an algorithm OID, as for keys Go cannot parse
func oidPublicPEM(t *testing.T, oid string) []byte {
	t.Helper()
	var o asn1.ObjectIdentifier
	for _, part := range strings.Split(oid, ".") {
		n, _ := strconv.Atoi(part)
		o = append(o, n)
	}
	der, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: o}, asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24}})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// jksStore is a version 2 JKS keystore with one trusted certificate per der
func jksStore(ders ...[]byte) []byte {
	utf := func(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }
	b := binary.BigEndian.AppendUint32(nil, 0xFEEDFEED)
	b = binary.BigEndian.AppendUint32(b, 2)
	b = binary.BigEndian.AppendUint32(b, uint32(len(ders)))
	for i, d := range ders {
		b = binary.BigEndian.AppendUint32(b, 2)
		b = append(b, utf(fmt.Sprintf("ca%d", i))...)
		b = binary.BigEndian.AppendUint64(b, 0)
		b = append(b, utf("X.509")...)
		b = binary.BigEndian.AppendUint32(b, uint32(len(d)))
		b = append(b, d...)
	}
	return append(b, make([]byte, 20)...)
}

func sshStr(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

func sshRSABlob(k *rsa.PublicKey) []byte {
	b := sshStr([]byte("ssh-rsa"))
	b = append(b, sshStr(big.NewInt(int64(k.E)).Bytes())...)
	return append(b, sshStr(append([]byte{0}, k.N.Bytes()...))...)
}

func opensshPEM(blob []byte, cipher string) []byte {
	b := []byte("openssh-key-v1\x00")
	b = append(b, sshStr([]byte(cipher))...)
	kdf := "none"
	if cipher != "none" {
		kdf = "bcrypt"
	}
	b = append(b, sshStr([]byte(kdf))...)
	b = append(b, sshStr(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(blob)...)
	b = append(b, sshStr([]byte("private part not read"))...)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b})
}

func mustDER(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pbes2Params builds PBES2 with PBKDF2 (keyLength set, prf left out when hash is "") and a cipher
func pbes2Params(t *testing.T, cipher, hash string) pkix.AlgorithmIdentifier {
	oid := func(s string) asn1.ObjectIdentifier {
		var o asn1.ObjectIdentifier
		for _, p := range strings.Split(s, ".") {
			n, _ := strconv.Atoi(p)
			o = append(o, n)
		}
		return o
	}
	var kdfParams []byte
	if hash == "" {
		kdfParams = mustDER(t, struct {
			Salt   []byte
			N, Len int
		}{[]byte("12345678"), 2048, 24})
	} else {
		kdfParams = mustDER(t, struct {
			Salt []byte
			N    int
			PRF  pkix.AlgorithmIdentifier
		}{[]byte("12345678"), 600000, pkix.AlgorithmIdentifier{Algorithm: oid(hash), Parameters: asn1.NullRawValue}})
	}
	params := mustDER(t, struct{ KDF, Enc pkix.AlgorithmIdentifier }{
		pkix.AlgorithmIdentifier{Algorithm: oid("1.2.840.113549.1.5.12"), Parameters: asn1.RawValue{FullBytes: kdfParams}},
		pkix.AlgorithmIdentifier{Algorithm: oid(cipher), Parameters: asn1.RawValue{FullBytes: mustDER(t, []byte("0123456789abcdef"))}},
	})
	return pkix.AlgorithmIdentifier{Algorithm: oid("1.2.840.113549.1.5.13"), Parameters: asn1.RawValue{FullBytes: params}}
}

func encPKCS8(t *testing.T, alg pkix.AlgorithmIdentifier) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: mustDER(t, struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}{alg, []byte("ciphertext")})})
}

func TestSchemeNames(t *testing.T) {
	b, _ := pem.Decode(encPKCS8(t, pbes2Params(t, "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.9")))
	if s, ok := pkcs8Scheme(b.Bytes); !ok || s.weak || s.name != "PBES2 AES-256-CBC, PBKDF2 HMAC-SHA-256, 600000 rounds" {
		t.Errorf("aes: %+v %v", s, ok)
	}
	b, _ = pem.Decode(encPKCS8(t, pbes2Params(t, "1.2.840.113549.3.7", "")))
	if s, ok := pkcs8Scheme(b.Bytes); !ok || !s.weak || s.name != "PBES2 3DES, PBKDF2 HMAC-SHA-1, 2048 rounds" {
		t.Errorf("3des: %+v %v", s, ok)
	}
	if s := opensshScheme("aes256-ctr", "bcrypt"); s.weak || s.name != "aes256-ctr with bcrypt" {
		t.Errorf("openssh: %+v", s)
	}
}

func ids(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	slices.Sort(out)
	return out
}

func TestFile(t *testing.T) {
	now := time.Now()
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ml87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	pubDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	certDER, _ := pem.Decode(certPEM(t, ecKey))
	edBlob := append(sshStr([]byte("ssh-ed25519")), sshStr(edKey.Public().(ed25519.PublicKey))...)

	cases := []struct {
		name    string
		file    string
		content []byte
		want    []string
	}{
		{"rsa cert", "server.crt", certPEM(t, rsaKey), []string{"cert-key-rsa"}},
		{"mldsa cert", "pq.pem", certPEM(t, ml87), []string{"cert-key-mldsa-cnsa2"}},
		{"der cert", "ca.der", certDER.Bytes, []string{"cert-key-ecc"}},
		{"chain", "chain.pem", append(certPEM(t, rsaKey), certPEM(t, ecKey)...), []string{"cert-key-ecc", "cert-key-rsa"}},
		{"pkcs8 rsa", "app.key", pkcs8PEM(t, rsaKey), []string{"key-private-in-repo", "key-rsa"}},
		{"pkcs1 rsa", "old.pem", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), []string{"key-private-in-repo", "key-rsa"}},
		{"pkcs8 mldsa", "pq.key", pkcs8PEM(t, ml87), []string{"key-mldsa-cnsa2", "key-private-in-repo"}},
		{"encrypted", "enc.key", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}}), []string{"key-encrypted-in-repo"}},
		{"pbes2 aes", "aes.key", encPKCS8(t, pbes2Params(t, "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.9")), []string{"key-encrypted-in-repo"}},
		{"pbes2 3des", "des3.key", encPKCS8(t, pbes2Params(t, "1.2.840.113549.3.7", "")), []string{"key-encrypted-in-repo", "key-encrypted-weak"}},
		{"pbes1", "old.key", encPKCS8(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}, Parameters: asn1.RawValue{FullBytes: mustDER(t, struct {
			Salt []byte
			N    int
		}{[]byte("12345678"), 2048})}}), []string{"key-encrypted-in-repo", "key-encrypted-weak"}},
		{"traditional pem", "trad.key", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: []byte{1}}), []string{"key-encrypted-in-repo", "key-encrypted-weak"}},
		{"openssh 3des", "old_ssh.key", opensshPEM(edBlob, "3des-cbc"), []string{"key-ecc", "key-encrypted-in-repo", "key-encrypted-weak"}},
		{"public key", "jwt.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), []string{"key-ecc"}},
		{"ssh public", "deploy.pub", []byte("ssh-rsa " + base64.StdEncoding.EncodeToString(sshRSABlob(&rsaKey.PublicKey)) + " ci@host\n"), []string{"key-rsa"}},
		{"openssh private", "id_ed25519", opensshPEM(edBlob, "none"), []string{"key-ecc", "key-private-in-repo"}},
		{"openssh encrypted", "id_rsa", opensshPEM(sshRSABlob(&rsaKey.PublicKey), "aes256-ctr"), []string{"key-encrypted-in-repo", "key-rsa"}},
		{"pkcs8 by oid", "kem.key", oidKeyPEM(t, "2.16.840.1.101.3.4.4.3"), []string{"key-mlkem-cnsa2", "key-private-in-repo"}},
		{"pkcs8 slh-dsa", "slh.key", oidKeyPEM(t, "2.16.840.1.101.3.4.3.21"), []string{"key-private-in-repo", "key-slhdsa"}},
		{"pkcs8 dsa", "dsa.key", oidKeyPEM(t, "1.2.840.10040.4.1"), []string{"key-dsa", "key-private-in-repo"}},
		{"pkcs8 unknown", "odd.key", oidKeyPEM(t, "1.2.3.4"), []string{"key-private-in-repo"}},
		{"keystore", "release.jks", []byte{0xfe, 0xed}, []string{"keystore-in-repo"}},
		{"truststore", "partner_truststore.jks", jksStore(certDER.Bytes), []string{"cert-key-ecc"}},
		{"public lms", "boot_lms.pem", oidPublicPEM(t, "1.2.840.113549.1.9.16.3.17"), []string{"key-lms-xmss"}},
		{"public xmss isara", "update_xmss.pem", oidPublicPEM(t, "0.4.0.127.0.15.1.1.13.0"), []string{"key-lms-xmss"}},
		{"public mlkem", "kem.pem", oidPublicPEM(t, "2.16.840.1.101.3.4.4.3"), []string{"key-mlkem-cnsa2"}},
		{"public unknown", "odd.pem", oidPublicPEM(t, "1.2.3.4"), nil},
		{"sec1 secp256k1", "wallet.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustDER(t, struct {
			Version    int
			PrivateKey []byte
			Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		}{1, make([]byte, 32), asn1.ObjectIdentifier{1, 3, 132, 0, 10}})}), []string{"key-ecc", "key-private-in-repo"}},
		{"k8s secret", "deploy/tls-secret.yaml", []byte("apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: " + base64.StdEncoding.EncodeToString(certPEM(t, rsaKey)) + "\n  tls.key: \"\"\n"), []string{"cert-key-rsa"}},
		{"plain yaml", "values.yml", []byte("image: nginx\ntls:\n  enabled: true\n"), nil},
		{"garbage", "notes.pem", []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !Wanted(c.file) {
				t.Fatalf("Wanted(%q) is false", c.file)
			}
			got := File(c.file, c.content, now)
			if g := ids(got); !slices.Equal(g, c.want) {
				t.Errorf("findings %v, want %v", g, c.want)
			}
			if c.name == "k8s secret" && len(got) > 0 && got[0].Location.Line != 5 {
				t.Errorf("line %d, want 5", got[0].Location.Line)
			}
		})
	}
}

func TestSSHKeySizeAndLines(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	line := "ssh-rsa " + base64.StdEncoding.EncodeToString(sshRSABlob(&rsaKey.PublicKey))
	fs := File("authorized_keys", []byte("# deploy keys\n"+line+"\n\n"+line+"\n"), time.Now())
	if len(fs) != 2 || fs[0].KeySize != 3072 || fs[0].Location.Line != 2 || fs[1].Location.Line != 4 {
		t.Errorf("got %+v", fs)
	}
}

func TestScanSkipsIgnoredDirs(t *testing.T) {
	dir := t.TempDir()
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for _, p := range []string{"certs/a.pem", "testdata/b.pem", "README.md"} {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, certPEM(t, ecKey), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fs, n, err := Scan(dir, Options{IgnoreDirs: []string{"testdata"}})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || len(fs) != 1 || fs[0].Location.Path != "certs/a.pem" || fs[0].Location.Line != 1 {
		t.Errorf("files %d, findings %+v", n, fs)
	}
}

func TestWanted(t *testing.T) {
	for _, n := range []string{"ssh_host_ed25519_key", "id_ecdsa", "Server.CRT", "bundle.pfx", "authorized_keys", "authorized_keys2", "id_rsa.bak", "keys.txt"} {
		if !Wanted(n) {
			t.Errorf("Wanted(%q) false", n)
		}
	}
	for _, n := range []string{"main.go", "monkey", "keys.md"} {
		if Wanted(n) {
			t.Errorf("Wanted(%q) true", n)
		}
	}
}

func TestJWKFiles(t *testing.T) {
	n := base64.RawURLEncoding.EncodeToString(append([]byte{0x80}, make([]byte, 255)...))
	set := `{"keys": [
  {"kty": "RSA", "kid": "a", "n": "` + n + `", "e": "AQAB"},
  {"kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": "secret"},
  {"kty": "AKP", "alg": "ML-DSA-87", "pub": "p"},
  {"kty": "oct", "k": "c2VjcmV0"}
]}`
	type got struct {
		rule string
		line int
		alg  string
		bits int
	}
	var fs []got
	for _, f := range File("auth/jwks.json", []byte(set), time.Now()) {
		fs = append(fs, got{f.RuleID, f.Location.Line, f.Algorithm, f.KeySize})
	}
	want := []got{{"key-rsa", 2, "RSA", 2048}, {"key-ecc", 3, "ECDSA P-256", 0}, {"key-private-in-repo", 3, "ECDSA P-256", 0},
		{"key-mldsa-cnsa2", 4, "ML-DSA-87", 0}, {"key-private-in-repo", 5, "shared secret (oct)", 0}}
	if !slices.Equal(fs, want) {
		t.Fatalf("got %v\nwant %v", fs, want)
	}

	one := File("keys/signing.jwk", []byte(`{"kty":"OKP","crv":"Ed25519","x":"x"}`), time.Now())
	if len(one) != 1 || one[0].RuleID != "key-ecc" || one[0].Algorithm != "Ed25519" {
		t.Fatalf("single JWK: %+v", one)
	}
	for _, name := range []string{"jwks.json", "app.jwk", "keys.jwks", "my-JWKS.json"} {
		if !Wanted(name) {
			t.Errorf("%s not wanted", name)
		}
	}
	for _, name := range []string{"package.json", "tsconfig.json"} {
		//read for a certificate in it, as text
		if isJWKFile(name) {
			t.Errorf("%s taken for a key set", name)
		}
	}
	if fs := File("jwks.json", []byte(`{"issuer": "x"}`), time.Now()); len(fs) != 0 {
		t.Fatalf("no keys: %+v", fs)
	}
	if fs := File("jwks.json", []byte(`not json`), time.Now()); len(fs) != 0 {
		t.Fatalf("bad json: %+v", fs)
	}
}

func TestEmbedded(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	src := append([]byte("PARTNER_CA = \"\"\"\n"), certPEM(t, k)...)
	src = append(src, "\"\"\"\n"...)
	got := Embedded("partner_ca.py", src, time.Now())
	if g := ids(got); !slices.Equal(g, []string{"cert-key-ecc"}) || got[0].Location.Line != 2 {
		t.Errorf("findings %v, want cert-key-ecc at line 2", g)
	}
	if got := Embedded("a.py", pkcs8PEM(t, k), time.Now()); len(got) != 0 {
		t.Errorf("a private key in source is left to the secret scanners, got %v", ids(got))
	}
}

// explicit wraps DER in the [0] tag of a ContentInfo or SafeBag
func explicit(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

// pfxFile is a PKCS#12 file of one shrouded key bag, protected by alg, with an HMAC-SHA-256 MAC
func pfxFile(t *testing.T, alg pkix.AlgorithmIdentifier) []byte {
	b, _ := pem.Decode(encPKCS8(t, alg))
	type bag struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	bags := mustDER(t, []bag{{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}, explicit(b.Bytes)}})
	type info struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}
	data := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	safe := mustDER(t, []info{{data, explicit(mustDER(t, bags))}})
	type digest struct {
		Algo   pkix.AlgorithmIdentifier
		Digest []byte
	}
	type macData struct {
		Mac        digest
		Salt       []byte
		Iterations int
	}
	return mustDER(t, struct {
		Version  int
		AuthSafe info
		MacData  macData
	}{3, info{data, explicit(mustDER(t, safe))},
		macData{digest{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue}, make([]byte, 32)}, []byte("salt"), 2048}})
}

func TestInventory(t *testing.T) {
	names := func(fs []model.Finding) string {
		var out []string
		for _, f := range fs {
			if f.RuleID != "inv-key-protection" || f.Level != model.LevelOK {
				t.Errorf("%s: %s %s", f.Algorithm, f.RuleID, f.Level)
			}
			out = append(out, f.Algorithm+" "+f.Primitive)
		}
		return strings.Join(out, ", ")
	}
	aes := pbes2Params(t, "2.16.840.1.101.3.4.1.42", "1.2.840.113549.2.9")
	if got := names(Inventory("app.key", encPKCS8(t, aes))); got != "AES-256-CBC block-cipher, PBKDF2-SHA256 kdf" {
		t.Errorf("pkcs8: %s", got)
	}
	if got := names(Inventory("app.key", encPKCS8(t, pbes2Params(t, "2.16.840.1.101.3.4.1.42", "")))); got != "AES-256-CBC block-cipher, PBKDF2-SHA1 kdf" {
		t.Errorf("pkcs8 default hash: %s", got)
	}
	//a weak scheme is a finding of its own, not inventory
	if got := names(Inventory("app.key", encPKCS8(t, pbes2Params(t, "1.2.840.113549.3.7", "")))); got != "" {
		t.Errorf("3des: %s", got)
	}
	if got := names(Inventory("client.p12", pfxFile(t, aes))); got != "AES-256-CBC block-cipher, PBKDF2-SHA256 kdf, HMAC-SHA256 mac" {
		t.Errorf("pkcs12: %s", got)
	}
	if got := Inventory("client.p12", []byte("not der")); len(got) != 0 {
		t.Errorf("not a PKCS#12 file: %v", got)
	}
}
