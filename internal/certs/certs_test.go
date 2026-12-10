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
	if got := findingIDs(Findings(root, model.Location{}, "certificate", now)); slices.Contains(got, "cert-sig-weak-hash") || !slices.Contains(got, "cert-sig-weak-hash-self") {
		t.Errorf("self-signed root should get only the info signature finding, got %v", got)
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

func TestLifetime(t *testing.T) {
	day := func(s string) time.Time { v, _ := time.Parse("2006-01-02", s); return v }
	cert := func(from, to time.Time) *x509.Certificate {
		return &x509.Certificate{NotBefore: from, NotAfter: to, PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}}
	}
	loc := model.Location{Endpoint: "tls://h:443"}
	cases := []struct {
		name     string
		c        *x509.Certificate
		now      time.Time
		want     string
		wantDays int
	}{
		//398 days issued before the first step, renewed after it
		{"old 398 days", cert(day("2026-02-01"), day("2027-03-06").Add(-time.Second)), day("2026-12-10"), "cert-lifetime-shrinks", 398},
		{"200 days renewed before the 100 day step", cert(day("2026-04-01"), day("2026-10-18").Add(-time.Second)), day("2026-06-01"), "", 200},
		{"200 days renewed after the 100 day step", cert(day("2026-12-01"), day("2027-06-19").Add(-time.Second)), day("2026-12-10"), "cert-lifetime-shrinks", 200},
		{"90 days", cert(day("2026-12-01"), day("2027-03-01").Add(-time.Second)), day("2026-12-10"), "", 90},
		{"over the limit", cert(day("2026-06-01"), day("2027-06-01")), day("2026-12-10"), "cert-lifetime-over-limit", 366},
		{"47 days in 2029", cert(day("2029-04-01"), day("2029-05-18").Add(-time.Second)), day("2029-04-10"), "", 47},
		{"48 days in 2029", cert(day("2029-04-01"), day("2029-05-19").Add(-time.Second)), day("2029-04-10"), "cert-lifetime-over-limit", 48},
		{"expired", cert(day("2026-01-01"), day("2026-06-01")), day("2026-12-10"), "", 152},
	}
	for _, tc := range cases {
		if got := LifetimeDays(tc.c); got != tc.wantDays {
			t.Errorf("%s: %d days, want %d", tc.name, got, tc.wantDays)
		}
		fs := Lifetime(tc.c, loc, tc.now)
		got := ""
		if len(fs) > 0 {
			got = fs[0].RuleID
		}
		if got != tc.want || len(fs) > 1 {
			t.Errorf("%s: got %+v, want %q", tc.name, fs, tc.want)
		}
	}
	ca := cert(day("2020-01-01"), day("2030-01-01"))
	ca.IsCA = true
	if fs := Lifetime(ca, loc, day("2026-12-10")); len(fs) != 0 {
		t.Errorf("CA certificate graded: %+v", fs)
	}
	if d, from := MaxLifetime(day("2027-03-14")); d != 200 || from != "2026-03-15" {
		t.Errorf("MaxLifetime 2027-03-14 = %d %s", d, from)
	}
}
