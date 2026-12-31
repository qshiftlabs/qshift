// Package certs grades X.509 certificates and keys: key algorithm and size, signature hash, expiry.
package certs

import (
	"bytes"
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// ExpiryWarnDays is how early an ending certificate is reported.
const ExpiryWarnDays = 30

// WaitPublicCA is the Finding.WaitingOn of a quantum-vulnerable key in a publicly trusted chain:
// public CAs cannot issue post-quantum certificates yet and browsers cannot check them.
const WaitPublicCA = "public certificate authorities and browsers"

// PublicCAFix replaces the fix of a finding that waits on WaitPublicCA.
const PublicCAFix = "Nothing to change now. Public certificate authorities cannot issue post-quantum certificates yet, and browsers cannot check them. When they can, the switch should be a normal certificate renewal, so keep renewal automatic."

// WaitOnPublicCA marks the quantum-vulnerable key findings of a publicly trusted chain as waiting.
func WaitOnPublicCA(fs []model.Finding) {
	waitOnPublicCA(fs, PublicCAFix)
}

func waitOnPublicCA(fs []model.Finding, fix string) {
	for i, f := range fs {
		if f.RuleID == "cert-key-rsa" || f.RuleID == "cert-key-ecc" {
			fs[i].WaitingOn, fs[i].Fix = WaitPublicCA, fix
		}
	}
}

// RootCopyFix replaces the fix of a key finding on a copy of a public root certificate in a repository
const RootCopyFix = "Nothing to change in this file now: it is a copy of a root certificate that Chrome trusts. Public certificate authorities cannot issue post-quantum certificates yet; update the copy when the root store changes."

// IsChromeRoot reports whether c is one of the trust anchors of Chrome's root store
func IsChromeRoot(c *x509.Certificate) bool {
	sum := sha256.Sum256(c.Raw)
	_, ok := chromeRootStore[hex.EncodeToString(sum[:])]
	return ok
}

// FileFindings are the Findings of a certificate stored in a file: the key of a copied public root
// certificate waits on the public certificate authorities, like the key of a publicly trusted chain.
func FileFindings(c *x509.Certificate, loc model.Location, what string, now time.Time) []model.Finding {
	fs := Findings(c, loc, what, now)
	if IsChromeRoot(c) {
		waitOnPublicCA(fs, RootCopyFix)
	}
	return fs
}

// Info is a short description of one certificate.
type Info = model.CertInfo

// Describe reads the parts of a certificate that matter for readiness.
func Describe(c *x509.Certificate) Info {
	alg, bits := KeyAlgorithm(c.PublicKey)
	sum := sha256.Sum256(c.Raw)
	return Info{
		Subject:     name(c.Subject.CommonName, c.Subject.String()),
		Issuer:      name(c.Issuer.CommonName, c.Issuer.String()),
		NotBefore:   c.NotBefore,
		NotAfter:    c.NotAfter,
		KeyAlg:      alg,
		KeyBits:     bits,
		SigAlg:      SignatureName(c),
		SelfSigned:  selfSigned(c),
		IsCA:        c.IsCA,
		Fingerprint: hex.EncodeToString(sum[:]),
	}
}

// selfSigned is true when the certificate is signed by its own key; Go refuses to check MD5 and SHA-1
// signatures, so those are checked here, as old roots in CA bundles use them
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	if c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
		return true
	}
	var h crypto.Hash
	var sum []byte
	switch c.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		s := sha1.Sum(c.RawTBSCertificate) // qshift:ignore go-weak-hash checks an old certificate signature to report it
		h, sum = crypto.SHA1, s[:]         // qshift:ignore go-weak-hash checks an old certificate signature to report it
	case x509.MD5WithRSA:
		s := md5.Sum(c.RawTBSCertificate) // qshift:ignore go-weak-hash checks an old certificate signature to report it
		h, sum = crypto.MD5, s[:]         // qshift:ignore go-weak-hash checks an old certificate signature to report it
	default:
		return false
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, h, sum, c.Signature) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, sum, c.Signature)
	}
	return false
}

// oldSigAlgs names signature algorithms Go does not parse, by OID
var oldSigAlgs = map[string]string{
	"1.2.840.113549.1.1.2": "MD2-RSA",
	"1.2.840.113549.1.1.3": "MD4-RSA",
	"1.3.14.3.2.29":        "SHA1-RSA",
	"1.3.14.3.2.27":        "DSA-SHA1",
}

// SignatureName names the signature algorithm of a certificate, also one Go does not know (MD2 or MD4 with RSA):
// then by its OID, never as Go's "0"
func SignatureName(c *x509.Certificate) string {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String()
	}
	var outer struct {
		TBS    asn1.RawValue
		SigAlg struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &outer); err != nil || len(outer.SigAlg.Algorithm) == 0 {
		return "unknown signature algorithm"
	}
	oid := outer.SigAlg.Algorithm.String()
	if n, ok := oldSigAlgs[oid]; ok {
		return n
	}
	return "signature algorithm " + oid
}

func name(cn, full string) string {
	if cn != "" {
		return cn
	}
	return full
}

// KeyAlgorithm names a public key and its size in bits (0 when the name says it, as for ML-DSA).
func KeyAlgorithm(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *ecdh.PublicKey:
		return "X25519", 256
	case *mldsa.PublicKey:
		return k.Parameters().String(), 0
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	default:
		return fmt.Sprintf("%T", pub), 0
	}
}

// Findings grades one certificate. what says where it was seen, for example "server certificate".
func Findings(c *x509.Certificate, loc model.Location, what string, now time.Time) []model.Finding {
	in := Describe(c)
	base := certFinding(loc)
	var out []model.Finding
	add := func(id string, lvl model.Level, alg, desc, fix string, bits int) {
		f := base
		f.RuleID, f.Level, f.Algorithm, f.Description, f.Fix, f.KeySize = id, lvl, alg, desc, fix, bits
		f.Snippet = fmt.Sprintf("%s: %s, issued by %s", what, in.Subject, in.Issuer)
		f.Cert = &in
		out = append(out, f)
	}

	if g, ok := gradeKey(in.KeyAlg, in.KeyBits, what); ok {
		add("cert-"+g.id, g.level, g.alg, g.desc, g.fix, g.bits)
	}

	//nobody checks the signature of a self-signed certificate: it is trusted as it is, or not at all
	sig := strings.ToUpper(in.SigAlg)
	weakSig := strings.Contains(sig, "MD5") || strings.Contains(sig, "SHA1") || strings.Contains(sig, "MD2") || strings.Contains(sig, "MD4")
	switch {
	case weakSig && !in.SelfSigned:
		add("cert-sig-weak-hash", model.LevelHigh, in.SigAlg, fmt.Sprintf("%s is signed with %s, which can be forged today", capital(what), in.SigAlg), "Reissue the certificate with SHA-256 or stronger.", 0)
	case weakSig:
		add("cert-sig-weak-hash-self", model.LevelInfo, in.SigAlg, fmt.Sprintf("%s is self-signed with %s: its own signature is not checked when it is trusted, so this is only listed for the inventory", capital(what), in.SigAlg), "Reissue it with SHA-256 or stronger when you next rotate it.", 0)
	}

	switch left := c.NotAfter.Sub(now); {
	case left < 0 && in.SelfSigned && in.IsCA:
		//an expired root in a CA bundle is just not used any more
		add("cert-expired", model.LevelInfo, in.KeyAlg, fmt.Sprintf("%s (a root) expired on %s and is no longer used to trust anything", capital(what), c.NotAfter.Format("2006-01-02")), "Remove it from the bundle when you next update it.", 0)
	case left < 0:
		add("cert-expired", model.LevelHigh, in.KeyAlg, fmt.Sprintf("%s expired on %s", capital(what), c.NotAfter.Format("2006-01-02")), "Renew the certificate.", 0)
	case left < ExpiryWarnDays*24*time.Hour:
		add("cert-expires-soon", model.LevelInfo, in.KeyAlg, fmt.Sprintf("%s expires on %s", capital(what), c.NotAfter.Format("2006-01-02")), "Renew the certificate.", 0)
	}
	return out
}

// belowCNSA1Note ends the text of a classic key that is not even CNSA 1.0, the interim NSA's advisory PP-26-4956 (December 2026) names until the CNSA 2.0 algorithms can be used
const belowCNSA1Note = "; for US national security systems it is also below CNSA 1.0 (P-384, RSA 3072+), the interim NSA asks for there until ML-DSA-87 or ML-KEM-1024 can be used"

// belowCNSA1 reports whether a classic key is below CNSA 1.0: curves other than P-384 and P-521, RSA under 3072 bits
func belowCNSA1(alg string, bits int) bool {
	switch {
	case alg == "RSA":
		return bits < 3072
	case alg == "ECDSA P-384", alg == "ECDSA P-521", alg == "ECDH P-384", alg == "ECDH P-521":
		return false
	}
	return strings.HasPrefix(alg, "ECDSA") || strings.HasPrefix(alg, "ECDH") || alg == "Ed25519" || alg == "X25519" || alg == "Ed448" || alg == "X448"
}

// nistSmallCurveNote ends the text of a key on a NIST curve under 384 bits (NIST transition timelines of 30 Dec 2026)
const nistSmallCurveNote = "; NIST deprecated curves under 384 bits on 30 Dec 2026 and disallows them for new signatures and key establishment after 2027"

// nistSmallCurve reports a NIST listed curve under 384 bits: P-224, P-256 and Ed25519 (X25519 and secp256k1 are not in NIST's tables)
func nistSmallCurve(alg string) bool {
	switch alg {
	case "ECDSA P-224", "ECDSA P-256", "ECDH P-224", "ECDH P-256", "Ed25519":
		return true
	}
	return false
}

type keyGrade struct {
	id, alg, desc, fix string
	level              model.Level
	bits               int
}

// gradeKey grades a public key algorithm; ok is false for algorithms it does not know
func gradeKey(alg string, bits int, what string) (keyGrade, bool) {
	w := capital(what)
	switch {
	case alg == "RSA":
		desc := fmt.Sprintf("%s has an RSA-%d key: quantum-vulnerable signature", w, bits)
		level := model.LevelCritical
		if model.WeakKeySize(alg, bits) {
			desc += ", and under 2048 bits it is weak today"
			level = model.LevelHigh
		} else if belowCNSA1(alg, bits) {
			desc += belowCNSA1Note
		}
		return keyGrade{"key-rsa", "RSA", desc, "Plan ML-DSA-87 once your CA and clients support it; until then use RSA 3072+ or ECDSA P-384 with short lifetimes.", level, bits}, true
	case alg == "DSA":
		return keyGrade{"key-dsa", "DSA", fmt.Sprintf("%s has a DSA key: quantum-vulnerable, and DSA is no longer approved for new signatures", w),
			"Replace it with an ECDSA P-384 or RSA 3072+ key now, and plan ML-DSA-87.", model.LevelHigh, bits}, true
	case strings.HasPrefix(alg, "ECDSA"), alg == "Ed25519", alg == "X25519", alg == "Ed448", alg == "X448":
		desc, fix := fmt.Sprintf("%s has an %s key: quantum-vulnerable", w, alg), "Plan ML-DSA-87 (signatures) or ML-KEM-1024 (key exchange) once your software supports it; keep keys easy to rotate."
		if nistSmallCurve(alg) {
			desc += nistSmallCurveNote
		}
		if belowCNSA1(alg, bits) {
			desc += belowCNSA1Note
			fix += " Where CNSA applies, P-384 is the interim until then."
		}
		return keyGrade{"key-ecc", alg, desc, fix, model.LevelCritical, 0}, true
	case alg == "ML-DSA-87":
		return keyGrade{"key-mldsa-cnsa2", alg, fmt.Sprintf("%s uses ML-DSA-87, the CNSA 2.0 signature", w), "", model.LevelOK, 0}, true
	case strings.HasPrefix(alg, "ML-DSA"):
		return keyGrade{"key-mldsa-below-cnsa2", alg, fmt.Sprintf("%s uses %s: post-quantum, but CNSA 2.0 requires ML-DSA-87", w, alg), "Use ML-DSA-87.", model.LevelMedium, 0}, true
	case alg == "ML-KEM-1024":
		return keyGrade{"key-mlkem-cnsa2", alg, fmt.Sprintf("%s uses ML-KEM-1024, the CNSA 2.0 key establishment", w), "", model.LevelOK, 0}, true
	case strings.HasPrefix(alg, "ML-KEM"):
		return keyGrade{"key-mlkem-below-cnsa2", alg, fmt.Sprintf("%s uses %s: post-quantum, but CNSA 2.0 requires ML-KEM-1024", w, alg), "Use ML-KEM-1024.", model.LevelMedium, 0}, true
	case alg == "SLH-DSA":
		return keyGrade{"key-slhdsa", alg, fmt.Sprintf("%s uses SLH-DSA: post-quantum (FIPS 205), but not a CNSA 2.0 algorithm", w), "For CNSA 2.0 use ML-DSA-87 (or LMS/XMSS for firmware signing).", model.LevelMedium, 0}, true
	case alg == "LMS", alg == "XMSS", alg == "XMSS-MT":
		return keyGrade{"key-lms-xmss", alg, fmt.Sprintf("%s uses %s: stateful hash-based signature (NIST SP 800-208), CNSA 2.0 approved for firmware and software signing", w, alg),
			"", model.LevelOK, 0}, true
	}
	return keyGrade{}, false
}

// KeyFindings grades a loose public or private key. private adds a finding for a key stored in clear.
func KeyFindings(pub any, loc model.Location, what string, private bool) []model.Finding {
	alg, bits := KeyAlgorithm(pub)
	out := KeyGradeFindings(alg, bits, loc, what)
	if private {
		out = append(out, PrivateKeyFinding(loc, alg, what))
	}
	return out
}

// KeyGradeFindings grades a key known only by its algorithm name (as KeyAlgorithm names it) and size.
func KeyGradeFindings(alg string, bits int, loc model.Location, what string) []model.Finding {
	g, ok := gradeKey(alg, bits, what)
	if !ok {
		return nil
	}
	f := certFinding(loc)
	f.Snippet, f.RuleID, f.Level, f.Algorithm, f.Description, f.Fix, f.KeySize = what, g.id, g.level, g.alg, g.desc, g.fix, g.bits
	return []model.Finding{f}
}

// TestKeyHint ends the fix of a key stored in the repository
const TestKeyHint = "If it is a test key, keep it under testdata/ or test/, which are skipped by default."

// certFinding is the base of every certificate and key finding
func certFinding(loc model.Location) model.Finding {
	return model.Finding{Kind: model.KindCertificate, Location: loc, Primitive: "signature", Confidence: "high"}
}

// PrivateKeyFinding reports a private key stored unencrypted in the repository.
func PrivateKeyFinding(loc model.Location, alg, what string) model.Finding {
	f := certFinding(loc)
	f.Snippet, f.RuleID, f.Level, f.Algorithm = what, "key-private-in-repo", model.LevelHigh, alg
	f.Description = "Unencrypted private key stored in the repository: anyone with read access has the key"
	f.Fix = "Move the key to a secret store, rotate it, and remove it from the history. " + TestKeyHint
	return f
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ChromeDistrustP256 is when Chrome stops trusting certificate authorities with an ECDSA P-256 key
// (blog.google/security/keeping-https-connections-safe-in-chrome, 2026-12-03); Edge does the same that day
// (Edge blog 2026-12-04) and Apple blocks its P-256 CA certificates then (Apple Root Program Policy 2.1, 1.7.1)
const ChromeDistrustP256 = "2027-03-15"

// WindowsDistrustP256Root is when Windows stops trusting ECDSA P-256 root certificates
// (Microsoft Trusted Root Program announcement, 2026-12-04)
const WindowsDistrustP256Root = "2027-02-23"

// lifetimeSteps are the most days a publicly trusted TLS certificate may last, by issue date
// (CA/Browser Forum ballot SC-081, Baseline Requirements 6.3.2)
var lifetimeSteps = []struct {
	from string
	days int
}{
	{"", 398},
	{"2026-03-15", 200},
	{"2027-03-15", 100},
	{"2029-03-15", 47},
}

// MaxLifetime is the most days a publicly trusted TLS certificate issued at t may last, and the date that limit starts
func MaxLifetime(t time.Time) (int, string) {
	days, from := lifetimeSteps[0].days, ""
	for _, s := range lifetimeSteps[1:] {
		if at, _ := time.Parse("2006-01-02", s.from); !t.Before(at) {
			days, from = s.days, s.from
		}
	}
	return days, from
}

// LifetimeDays is how many days a certificate lasts, counted as the Baseline Requirements do:
// notBefore through notAfter inclusive, any part of a day counting as a day
func LifetimeDays(c *x509.Certificate) int {
	secs := int64(c.NotAfter.Sub(c.NotBefore)/time.Second) + 1
	return int((secs + 86399) / 86400)
}

// Lifetime grades how long the server certificate of a publicly trusted chain lasts against the CA/Browser Forum limits
func Lifetime(c *x509.Certificate, loc model.Location, now time.Time) []model.Finding {
	if c.IsCA || c.NotAfter.Before(now) {
		return nil
	}
	in := Describe(c)
	days := LifetimeDays(c)
	f := certFinding(loc)
	f.Algorithm, f.Cert = in.KeyAlg, &in
	f.Snippet = "server certificate: " + in.Subject + ", issued by " + in.Issuer
	issuedMax, issuedFrom := MaxLifetime(c.NotBefore)
	if days > issuedMax {
		since := "issued then"
		if issuedFrom != "" {
			since = "issued from " + issuedFrom
		}
		f.RuleID, f.Level = "cert-lifetime-over-limit", model.LevelMedium
		f.Description = fmt.Sprintf("The server certificate lasts %d days, more than the %d days the CA/Browser Forum allows for certificates %s, so browsers may refuse it", days, issuedMax, since)
		f.Fix = "Reissue it from a public CA, which keeps to the limit, and automate the renewal."
		return []model.Finding{f}
	}
	//its renewal is issued by NotAfter at the latest and falls under the limit of that date
	nextMax, nextFrom := MaxLifetime(c.NotAfter)
	if days <= nextMax || nextFrom == "" {
		return nil
	}
	f.RuleID, f.Level = "cert-lifetime-shrinks", model.LevelInfo
	f.Description = fmt.Sprintf("The server certificate lasts %d days, and its renewal (due by %s) can last at most %d days: public certificates get shorter, %s", days, c.NotAfter.Format("2006-01-02"), nextMax, lifetimeSchedule())
	f.Fix = "Automate the renewal (ACME, for example certbot or your host's or load balancer's managed certificates). Automatic renewal also makes the later move to post-quantum certificates a normal renewal."
	return []model.Finding{f}
}

// lifetimeSchedule is the coming limits in words
func lifetimeSchedule() string {
	var parts []string
	for _, s := range lifetimeSteps[1:] {
		parts = append(parts, fmt.Sprintf("%d days from %s", s.days, s.from))
	}
	return strings.Join(parts, ", ")
}

// ChromeP256CA reports the CA certificates of a verified public chain (intermediates and root) that
// have an ECDSA P-256 key: fixable today by moving to a CA with a P-384 or RSA key.
func ChromeP256CA(chain []*x509.Certificate, loc model.Location) []model.Finding {
	var out []model.Finding
	for _, c := range chain {
		if !c.IsCA {
			continue
		}
		k, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok || k.Curve.Params().Name != "P-256" {
			continue
		}
		in := Describe(c)
		f := certFinding(loc)
		f.RuleID, f.Level, f.Algorithm, f.KeySize, f.Cert = "cert-ca-p256-chrome", model.LevelMedium, in.KeyAlg, in.KeyBits, &in
		f.Snippet = "CA certificate: " + in.Subject
		f.Description = "The certificate chains to a certificate authority with an ECDSA P-256 key (" + in.Subject + "): Chrome and Edge stop trusting these on " + ChromeDistrustP256 + " and show a full-page warning, and Apple blocks such CA certificates the same day"
		by := ChromeDistrustP256
		if selfSigned(c) {
			f.Description += "; this is the root, and Windows stops trusting P-256 roots earlier, on " + WindowsDistrustP256Root
			by = WindowsDistrustP256Root
		}
		f.Fix = "Get a certificate from a CA whose keys are ECDSA P-384 or RSA (ask your CA or hosting provider for such a chain) and install it before " + by + "."
		out = append(out, f)
	}
	return out
}
