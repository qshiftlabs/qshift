package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

func makeCert(t *testing.T, key crypto.Signer, sig x509.SignatureAlgorithm, notAfter time.Time) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "c.test"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           notAfter,
		SignatureAlgorithm: sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func findingIDs(fs []model.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func TestFindings(t *testing.T) {
	now := time.Now()
	year := now.Add(365 * 24 * time.Hour)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ml87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ml65, _ := mldsa.GenerateKey(mldsa.MLDSA65())

	cases := []struct {
		name    string
		cert    *x509.Certificate
		want    []string
		keyName string
	}{
		{"rsa", makeCert(t, rsaKey, 0, year), []string{"cert-key-rsa"}, "RSA"},
		{"ecdsa", makeCert(t, ecKey, 0, year), []string{"cert-key-ecc"}, "ECDSA P-384"},
		{"mldsa87", makeCert(t, ml87, 0, year), []string{"cert-key-mldsa-cnsa2"}, "ML-DSA-87"},
		{"mldsa65", makeCert(t, ml65, 0, year), []string{"cert-key-mldsa-below-cnsa2"}, "ML-DSA-65"},
		{"expired", makeCert(t, ecKey, 0, now.Add(-time.Minute)), []string{"cert-key-ecc", "cert-expired"}, "ECDSA P-384"},
		{"ending", makeCert(t, ecKey, 0, now.Add(10*24*time.Hour)), []string{"cert-key-ecc", "cert-expires-soon"}, "ECDSA P-384"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := findingIDs(Findings(c.cert, model.Location{Path: "x.pem"}, "certificate", now))
			if !slices.Equal(got, c.want) {
				t.Errorf("findings %v, want %v", got, c.want)
			}
			if in := Describe(c.cert); in.KeyAlg != c.keyName || !in.SelfSigned {
				t.Errorf("describe %+v", in)
			}
		})
	}
}

func TestRSAKeySize(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 3072)
	fs := Findings(makeCert(t, k, 0, time.Now().Add(time.Hour*48*30)), model.Location{}, "certificate", time.Now())
	if len(fs) != 1 || fs[0].KeySize != 3072 || fs[0].Level != model.LevelCritical {
		t.Errorf("got %+v", fs)
	}
}

func TestChromeP256CA(t *testing.T) {
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ca := func(k crypto.Signer, isCA bool) *x509.Certificate {
		c := makeCert(t, k, x509.ECDSAWithSHA256, time.Now().Add(time.Hour))
		c.IsCA = isCA
		return c
	}
	chain := []*x509.Certificate{ca(k256, false), ca(k384, true), ca(k256, true)}
	fs := ChromeP256CA(chain, model.Location{Endpoint: "tls://h:443"})
	if len(fs) != 1 || fs[0].RuleID != "cert-ca-p256-chrome" || fs[0].Level != model.LevelMedium {
		t.Fatalf("want one P-256 CA finding, got %+v", fs)
	}
	if fs := ChromeP256CA(chain[:2], model.Location{}); len(fs) != 0 {
		t.Errorf("leaf P-256 key and P-384 CA should pass, got %+v", fs)
	}
}

func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSelfSignedWeakSignature(t *testing.T) {
	now := time.Now()
	root := readCert(t, "testdata/sha1-root.pem")
	if !Describe(root).SelfSigned {
		t.Fatal("SHA-1 root should count as self-signed")
	}
	if got := findingIDs(Findings(root, model.Location{}, "certificate", now)); slices.Contains(got, "cert-sig-weak-hash") {
		t.Errorf("self-signed root should not get a signature finding, got %v", got)
	}
	leaf := readCert(t, "testdata/sha1-leaf.pem")
	if got := findingIDs(Findings(leaf, model.Location{}, "certificate", now)); !slices.Contains(got, "cert-sig-weak-hash") {
		t.Errorf("SHA-1 signed leaf should get a signature finding, got %v", got)
	}
}

func TestExpiredRoot(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now()
	c := makeCert(t, k, 0, now.Add(-time.Minute))
	c.IsCA = true
	for _, f := range Findings(c, model.Location{}, "certificate", now) {
		if f.RuleID == "cert-expired" && f.Level != model.LevelInfo {
			t.Errorf("expired root should be info, got %s", f.Level)
		}
	}
}
