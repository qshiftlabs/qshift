// Package certs grades X.509 certificates and keys: key algorithm and size, signature hash, expiry.
package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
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
	for i, f := range fs {
		if f.RuleID == "cert-key-rsa" || f.RuleID == "cert-key-ecc" {
			fs[i].WaitingOn, fs[i].Fix = WaitPublicCA, PublicCAFix
		}
	}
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
		SigAlg:      c.SignatureAlgorithm.String(),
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
		h, sum = crypto.SHA1, s[:]
	case x509.MD5WithRSA:
		s := md5.Sum(c.RawTBSCertificate) // qshift:ignore go-weak-hash checks an old certificate signature to report it
		h, sum = crypto.MD5, s[:]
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
	default:
		return fmt.Sprintf("%T", pub), 0
	}
}

// Findings grades one certificate. what says where it was seen, for example "server certificate".
func Findings(c *x509.Certificate, loc model.Location, what string, now time.Time) []model.Finding {
	in := Describe(c)
	base := model.Finding{Kind: model.KindCertificate, Location: loc, Primitive: "signature", Confidence: "high"}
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
	if !in.SelfSigned && (strings.Contains(sig, "MD5") || strings.Contains(sig, "SHA1") || strings.Contains(sig, "MD2")) {
		add("cert-sig-weak-hash", model.LevelHigh, in.SigAlg, fmt.Sprintf("%s is signed with %s, which can be forged today", capital(what), in.SigAlg), "Reissue the certificate with SHA-256 or stronger.", 0)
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
		}
		return keyGrade{"key-rsa", "RSA", desc, "Plan ML-DSA-87 once your CA and clients support it; until then use RSA 3072+ or ECDSA P-384 with short lifetimes.", level, bits}, true
	case alg == "DSA":
		return keyGrade{"key-dsa", "DSA", fmt.Sprintf("%s has a DSA key: quantum-vulnerable, and DSA is no longer approved for new signatures", w),
			"Replace it with an ECDSA P-384 or RSA 3072+ key now, and plan ML-DSA-87.", model.LevelHigh, bits}, true
	case strings.HasPrefix(alg, "ECDSA"), alg == "Ed25519", alg == "X25519", alg == "Ed448", alg == "X448":
		return keyGrade{"key-ecc", alg, fmt.Sprintf("%s has an %s key: quantum-vulnerable", w, alg),
			"Plan ML-DSA-87 (signatures) or ML-KEM-1024 (key exchange) once your software supports it; keep keys easy to rotate.", model.LevelCritical, 0}, true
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
	return []model.Finding{{Kind: model.KindCertificate, Location: loc, Primitive: "signature", Confidence: "high", Snippet: what,
		RuleID: g.id, Level: g.level, Algorithm: g.alg, Description: g.desc, Fix: g.fix, KeySize: g.bits}}
}

// PrivateKeyFinding reports a private key stored unencrypted in the repository.
func PrivateKeyFinding(loc model.Location, alg, what string) model.Finding {
	return model.Finding{Kind: model.KindCertificate, Location: loc, Confidence: "high", Snippet: what,
		RuleID: "key-private-in-repo", Level: model.LevelHigh, Algorithm: alg, Primitive: "signature",
		Description: "Unencrypted private key stored in the repository: anyone with read access has the key",
		Fix:         "Move the key to a secret store, rotate it, and remove it from the history. If it is a test key, keep it under testdata/ or test/, which are skipped by default."}
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ChromeDistrustP256 is when Chrome stops trusting certificate authorities with an ECDSA P-256 key
// (blog.google/security/keeping-https-connections-safe-in-chrome, 2026-12-03)
const ChromeDistrustP256 = "2027-03-15"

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
		out = append(out, model.Finding{
			RuleID: "cert-ca-p256-chrome", Kind: model.KindCertificate, Location: loc, Primitive: "signature", Confidence: "high",
			Level: model.LevelMedium, Algorithm: in.KeyAlg, KeySize: in.KeyBits, Cert: &in,
			Description: "The certificate chains to a certificate authority with an ECDSA P-256 key (" + in.Subject + "): Chrome stops trusting these on " + ChromeDistrustP256 + " and shows a full-page warning",
			Fix:         "Get a certificate from a CA whose keys are ECDSA P-384 or RSA (ask your CA or hosting provider for such a chain) and install it before " + ChromeDistrustP256 + ".",
			Snippet:     "CA certificate: " + in.Subject,
		})
	}
	return out
}
