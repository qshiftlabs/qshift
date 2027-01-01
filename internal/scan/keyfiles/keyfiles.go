// Package keyfiles finds certificates and keys stored in a repository and grades them.
package keyfiles

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

const maxFileBytes = 1 << 20

// Extensions read as PEM or DER.
var pemExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true, ".csr": true}

// Extensions reported by presence only (password protected or binary stores).
var storeExts = map[string]string{".p12": "PKCS#12 bundle", ".pfx": "PKCS#12 bundle", ".jks": "Java keystore", ".keystore": "Java keystore", ".bks": "Bouncy Castle keystore"}

// Default OpenSSH key file names, which have no extension, and the authorized keys lists.
var sshKeyNames = map[string]bool{"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true, "id_ecdsa_sk": true, "id_ed25519_sk": true,
	"authorized_keys": true, "authorized_keys2": true}

// Kubernetes manifests, read for certificates and keys stored inline in Secrets.
var yamlExts = map[string]bool{".yaml": true, ".yml": true}

// secretValue is a base64 PEM value (LS0t = "---") of a TLS Secret key: tls.crt, ca.crt or tls.key.
var secretValue = regexp.MustCompile(`(?m)^[ \t]*["']?(tls\.crt|ca\.crt|tls\.key)["']?:[ \t]*["']?(LS0t[A-Za-z0-9+/=]+)`)

// Options control a key file scan.
type Options struct {
	// IgnoreDirs are folder names skipped anywhere, matched case-insensitively
	IgnoreDirs []string
	// Exclude skips files and folders by their slash path relative to the root
	Exclude func(rel string, dir bool) bool
	// OnSkip is told about folders and files that could not be read
	OnSkip func(rel string, err error)
	Now    time.Time
	// OnInventory is told what protects password protected key files (see Inventory); nil skips that
	OnInventory func([]model.Finding)
}

// Wanted reports whether a file name is one this scanner reads.
func Wanted(name string) bool {
	lower := strings.ToLower(name)
	ext := filepath.Ext(lower)
	isHostKey := strings.HasPrefix(lower, "ssh_host_") && strings.HasSuffix(lower, "_key")
	return pemExts[ext] || storeExts[ext] != "" || sshKeyNames[lower] || sshKeySuffix.MatchString(lower) || isHostKey || yamlExts[ext] || isJWKFile(lower)
}

// sshKeySuffix matches renamed OpenSSH keys: deploy_id_ed25519, ci-id_rsa
var sshKeySuffix = regexp.MustCompile(`[_.-]id_(rsa|dsa|ecdsa|ed25519)(_sk)?$`)

// Scan walks root and grades every certificate and key file. It returns findings and the number of files read.
func Scan(root string, opts Options) ([]model.Finding, int, error) {
	list, err := walk.List(root, walk.Options{IgnoreDirs: opts.IgnoreDirs, Exclude: opts.Exclude, OnSkip: opts.OnSkip})
	if err != nil {
		return nil, 0, err
	}
	out, files := ScanFiles(list, opts)
	return out, files, nil
}

// ScanFiles grades the certificate and key files among files, a list from walk.List. opts.IgnoreDirs and
// opts.Exclude are left to the list.
func ScanFiles(list []walk.File, opts Options) ([]model.Finding, int) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	var wanted []walk.File
	for _, f := range list {
		if Wanted(f.Entry.Name()) {
			wanted = append(wanted, f)
		}
	}
	var out []model.Finding
	files := 0
	walk.Read(wanted, maxFileBytes, opts.OnSkip, func(f walk.File, content []byte) {
		content = walk.Decode(content)
		fs := File(f.Rel, content, opts.Now)
		//a YAML or JSON file counts only when it holds a certificate or key
		if lower := strings.ToLower(f.Rel); len(fs) == 0 && (yamlExts[filepath.Ext(lower)] || filepath.Ext(lower) == ".json") {
			return
		}
		files++
		out = append(out, fs...)
		if opts.OnInventory != nil {
			if inv := Inventory(f.Rel, content); len(inv) > 0 {
				opts.OnInventory(inv)
			}
		}
	})
	return out, files
}

// File grades the content of one certificate or key file.
func File(rel string, content []byte, now time.Time) []model.Finding {
	lower := strings.ToLower(filepath.Base(rel))
	ext := filepath.Ext(lower)
	if yamlExts[ext] {
		return secretFile(rel, content, now)
	}
	if isJWKFile(lower) {
		return jwkFile(rel, content)
	}
	if kind := storeExts[ext]; kind != "" {
		//JKS and JCEKS store certificates in the clear; then only private keys stay unread
		if fs, keys, ok := jksFindings(model.Location{Path: rel, Line: 1}, content, now); ok {
			if keys == 0 {
				return fs
			}
			return append(fs, model.Finding{
				RuleID: "keystore-in-repo", Kind: model.KindCertificate, Location: model.Location{Path: rel, Line: 1}, Level: model.LevelInfo,
				Algorithm: kind, Confidence: "medium", Snippet: kind,
				Description: kind + " in the repository: its certificates were read, its private keys are password protected and were not",
				Fix:         "List the key algorithms (keytool -list -v) and keep stores out of the repository.",
			})
		}
		return []model.Finding{{
			RuleID: "keystore-in-repo", Kind: model.KindCertificate, Location: model.Location{Path: rel, Line: 1}, Level: model.LevelInfo,
			Algorithm: kind, Confidence: "medium", Snippet: kind,
			Description: kind + " in the repository: its keys and certificates are password protected and were not read",
			Fix:         "List the algorithms inside (keytool -list -v, or openssl pkcs12 -info) and keep stores out of the repository.",
		}}
	}
	if bytes.Contains(content, []byte("-----BEGIN ")) {
		return pemFile(rel, content, now)
	}
	if fs := sshPublicFile(rel, content); len(fs) > 0 {
		return fs
	}
	if ext == ".der" || ext == ".cer" || ext == ".crt" || ext == ".key" {
		return derBlock(model.Location{Path: rel, Line: 1}, content, now)
	}
	return nil
}

// Embedded grades the certificates and public keys pasted into a source file (a pinned partner CA in a
// string); private keys there are left to the secret scanners
func Embedded(rel string, content []byte, now time.Time) []model.Finding {
	if !bytes.Contains(content, []byte("-----BEGIN CERTIFICATE-----")) && !bytes.Contains(content, []byte("-----BEGIN PUBLIC KEY-----")) {
		return nil
	}
	var out []model.Finding
	eachPEM(content, func(block *pem.Block, line int) {
		if block.Type == "CERTIFICATE" || block.Type == "PUBLIC KEY" {
			out = append(out, pemBlock(model.Location{Path: rel, Line: line}, block, now)...)
		}
	})
	return out
}

// secretFile grades the base64 PEM values of TLS Secrets in a Kubernetes manifest, at the line of each value.
func secretFile(rel string, content []byte, now time.Time) []model.Finding {
	if !bytes.Contains(content, []byte("LS0t")) {
		return nil
	}
	var out []model.Finding
	for _, m := range secretValue.FindAllSubmatchIndex(content, -1) {
		der, err := base64.StdEncoding.DecodeString(string(content[m[4]:m[5]]))
		if err != nil || !bytes.Contains(der, []byte("-----BEGIN ")) {
			continue
		}
		line := 1 + bytes.Count(content[:m[4]], []byte("\n"))
		for _, f := range pemFile(rel, der, now) {
			f.Location.Line = line
			out = append(out, f)
		}
	}
	return out
}

func pemFile(rel string, content []byte, now time.Time) []model.Finding {
	var out []model.Finding
	eachPEM(content, func(block *pem.Block, line int) {
		out = append(out, pemBlock(model.Location{Path: rel, Line: line}, block, now)...)
	})
	return out
}

// eachPEM calls fn for every PEM block in content with the line it starts on
func eachPEM(content []byte, fn func(block *pem.Block, line int)) {
	rest := content
	for {
		start := bytes.Index(rest, []byte("-----BEGIN "))
		if start < 0 {
			return
		}
		line := 1 + bytes.Count(content[:len(content)-len(rest)+start], []byte("\n"))
		block, next := pem.Decode(rest[start:])
		if block == nil {
			//skip a broken block and keep looking
			rest = rest[start+len("-----BEGIN "):]
			continue
		}
		rest = next
		fn(block, line)
	}
}

func pemBlock(loc model.Location, b *pem.Block, now time.Time) []model.Finding {
	switch b.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil
		}
		return certs.FileFindings(c, loc, "certificate", now)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		r, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil {
			return nil
		}
		return certs.KeyFindings(r.PublicKey, loc, "certificate request", false)
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return certs.KeyGradeFindings(spkiAlgName(b.Bytes), 0, loc, "public key")
		}
		return certs.KeyFindings(k, loc, "public key", false)
	case "RSA PUBLIC KEY":
		k, err := x509.ParsePKCS1PublicKey(b.Bytes) // qshift:ignore go-x509-classic-key the scanner reads classic keys to report them
		if err != nil {
			return nil
		}
		return certs.KeyFindings(k, loc, "public key", false)
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		if dek, enc := b.Headers["DEK-Info"]; enc {
			return encryptedFindings(loc, pemScheme(dek), true)
		}
		pub, err := privatePublic(b.Type, b.Bytes)
		if err != nil {
			//Go does not parse every PKCS#8 layout (OpenSSL writes ML-DSA keys as seed plus expanded key), so name it by its OID
			alg := pkcs8AlgName(b.Bytes)
			if alg == "" && b.Type == "EC PRIVATE KEY" {
				alg = sec1AlgName(b.Bytes)
			}
			if alg == "DSA" {
				return []model.Finding{dsa(loc), certs.PrivateKeyFinding(loc, "DSA", "private key")}
			}
			if alg != "" {
				return append(certs.KeyGradeFindings(alg, 0, loc, "private key"), certs.PrivateKeyFinding(loc, alg, "private key"))
			}
			return []model.Finding{certs.PrivateKeyFinding(loc, "unknown", "private key")}
		}
		return certs.KeyFindings(pub, loc, "private key", true)
	case "ENCRYPTED PRIVATE KEY":
		s, ok := pkcs8Scheme(b.Bytes)
		return encryptedFindings(loc, s, ok)
	case "OPENSSH PRIVATE KEY":
		return opensshPrivate(loc, b.Bytes)
	case "DSA PRIVATE KEY":
		return []model.Finding{dsa(loc), certs.PrivateKeyFinding(loc, "DSA", "private key")}
	}
	return nil
}

func derBlock(loc model.Location, der []byte, now time.Time) []model.Finding {
	if c, err := x509.ParseCertificate(der); err == nil {
		return certs.FileFindings(c, loc, "certificate", now)
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		return certs.KeyFindings(k, loc, "public key", false)
	}
	for _, t := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		if pub, err := privatePublic(t, der); err == nil {
			return certs.KeyFindings(pub, loc, "private key", true)
		}
	}
	if alg := spkiAlgName(der); alg != "" && alg != "DSA" {
		return certs.KeyGradeFindings(alg, 0, loc, "public key")
	}
	return nil
}

func privatePublic(typ string, der []byte) (any, error) {
	var k any
	var err error
	switch typ {
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(der) // qshift:ignore go-x509-classic-key the scanner reads classic keys to report them
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(der) // qshift:ignore go-x509-classic-key the scanner reads classic keys to report them
	default:
		k, err = x509.ParsePKCS8PrivateKey(der)
	}
	if err != nil {
		return nil, err
	}
	if p, ok := k.(crypto.Signer); ok {
		return p.Public(), nil
	}
	if p, ok := k.(interface{ PublicKey() *ecdh.PublicKey }); ok {
		return p.PublicKey(), nil
	}
	return nil, errors.New("key type without a public key")
}

// Post-quantum algorithm OIDs (NIST CSOR, 2.16.840.1.101.3.4).
var pqOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	//HSS/LMS (RFC 8708), XMSS and XMSS^MT (RFC 9802), and the older ISARA arcs Bouncy Castle still writes
	"1.2.840.113549.1.9.16.3.17": "LMS", "1.3.6.1.5.5.7.6.34": "XMSS", "1.3.6.1.5.5.7.6.35": "XMSS-MT",
	"0.4.0.127.0.15.1.1.13.0": "XMSS", "0.4.0.127.0.15.1.1.14.0": "XMSS-MT",
}

// spkiAlgName names the algorithm of a public key Go cannot parse from its AlgorithmIdentifier only
func spkiAlgName(der []byte) string {
	var k struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return ""
	}
	if k.Algo.Algorithm.String() == ecPublicKeyOID {
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(k.Algo.Parameters.FullBytes, &curve); err == nil {
			return ecCurveAlg(curve.String())
		}
	}
	return oidAlgName(k.Algo.Algorithm.String())
}

// dsaOID is id-dsa: Go parses no DSA private keys, so a PKCS#8 DSA key is named by its OID
const dsaOID = "1.2.840.10040.4.1"

// pkcs8AlgName names the algorithm of a PKCS#8 key from its AlgorithmIdentifier only
func pkcs8AlgName(der []byte) string {
	var k struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return ""
	}
	if k.Algo.Algorithm.String() == ecPublicKeyOID {
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(k.Algo.Parameters.FullBytes, &curve); err == nil {
			return ecCurveAlg(curve.String())
		}
	}
	return oidAlgName(k.Algo.Algorithm.String())
}

// id-ecPublicKey, and the named curves Go does not parse (it knows only the NIST P curves)
const ecPublicKeyOID = "1.2.840.10045.2.1"

var otherCurves = map[string]string{
	"1.3.132.0.10":          "secp256k1",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

func ecCurveAlg(oid string) string {
	if c, ok := otherCurves[oid]; ok {
		return "ECDSA " + c
	}
	return ""
}

// sec1AlgName names an EC PRIVATE KEY (SEC 1) on a curve Go does not parse, from its curve OID
func sec1AlgName(der []byte) string {
	var k struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return ""
	}
	return ecCurveAlg(k.Curve.String())
}

func oidAlgName(oid string) string {
	if oid == dsaOID {
		return "DSA"
	}
	if n, ok := pqOIDs[oid]; ok {
		return n
	}
	//SLH-DSA parameter sets are 2.16.840.1.101.3.4.3.20 to .31
	var last int
	if _, err := fmt.Sscanf(oid, "2.16.840.1.101.3.4.3.%d", &last); err == nil && last >= 20 && last <= 31 {
		return "SLH-DSA"
	}
	return ""
}

func encryptedKey(loc model.Location) model.Finding {
	return model.Finding{RuleID: "key-encrypted-in-repo", Kind: model.KindCertificate, Location: loc, Level: model.LevelInfo, Confidence: "high",
		Algorithm: "encrypted", Snippet: "encrypted private key",
		Description: "Password protected private key in the repository: its algorithm was not read",
		Fix:         "Check its algorithm (openssl pkey -in FILE -noout -text) and keep keys in a secret store."}
}

func dsa(loc model.Location) model.Finding {
	return model.Finding{RuleID: "key-dsa", Kind: model.KindCertificate, Location: loc, Level: model.LevelHigh, Confidence: "high",
		Algorithm: "DSA", Primitive: "signature", Snippet: "DSA key",
		Description: "DSA key: deprecated today (FIPS 186-5) and quantum-vulnerable",
		Fix:         "Replace with ML-DSA-87 where supported, else ECDSA P-384 or Ed25519."}
}

// sshString reads one SSH wire format string
func sshString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("short")
	}
	n := binary.BigEndian.Uint32(b)
	if uint32(len(b)-4) < n {
		return nil, nil, errors.New("short")
	}
	return b[4 : 4+n], b[4+n:], nil
}

// sshKeyName names an SSH public key blob: algorithm and bits
func sshKeyName(blob []byte) (string, int, error) {
	typ, rest, err := sshString(blob)
	if err != nil {
		return "", 0, err
	}
	t := string(typ)
	switch {
	case t == "ssh-rsa":
		_, rest, err = sshString(rest) // e
		if err != nil {
			return "", 0, err
		}
		n, _, err := sshString(rest)
		if err != nil {
			return "", 0, err
		}
		return "RSA", new(big.Int).SetBytes(n).BitLen(), nil
	case t == "ssh-dss":
		return "DSA", 1024, nil
	case strings.HasPrefix(t, "ecdsa-sha2-nistp"), strings.HasPrefix(t, "sk-ecdsa-sha2-nistp"):
		curve := t[strings.Index(t, "nistp")+5:]
		curve = strings.TrimSuffix(curve, "@openssh.com")
		return "ECDSA P-" + curve, 0, nil
	case t == "ssh-ed25519", t == "sk-ssh-ed25519@openssh.com":
		return "Ed25519", 0, nil
	case strings.HasPrefix(t, "ssh-mldsa"):
		return "ML-DSA-" + strings.TrimPrefix(t, "ssh-mldsa"), 0, nil
	}
	return t, 0, nil
}

func sshFindings(loc model.Location, alg string, bits int, what string, private bool) []model.Finding {
	if alg == "DSA" {
		out := []model.Finding{dsa(loc)}
		if private {
			out = append(out, certs.PrivateKeyFinding(loc, alg, what))
		}
		return out
	}
	out := certs.KeyGradeFindings(alg, bits, loc, what)
	if private {
		out = append(out, certs.PrivateKeyFinding(loc, alg, what))
	}
	return out
}

func sshPublicFile(rel string, content []byte) []model.Finding {
	var out []model.Finding
	for i, line := range strings.Split(string(content), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		//the key type may follow authorized_keys options, so look for "<type> <base64>" anywhere
		alg, bits := "", 0
		for j := 0; j+1 < len(f) && alg == ""; j++ {
			if !strings.HasPrefix(f[j], "ssh-") && !strings.HasPrefix(f[j], "ecdsa-sha2-") && !strings.HasPrefix(f[j], "sk-") {
				continue
			}
			blob, err := base64.StdEncoding.DecodeString(f[j+1])
			if err != nil {
				continue
			}
			if a, b, err := sshKeyName(blob); err == nil {
				alg, bits = a, b
			}
		}
		if alg == "" {
			continue
		}
		out = append(out, sshFindings(model.Location{Path: rel, Line: i + 1}, alg, bits, "SSH public key", false)...)
	}
	return out
}

// opensshPrivate reads the public part and the cipher of an "openssh-key-v1" file; the private part is never decoded
func opensshPrivate(loc model.Location, b []byte) []model.Finding {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return nil
	}
	b = b[len(magic):]
	cipher, b, err := sshString(b)
	if err != nil {
		return nil
	}
	kdf, b, err := sshString(b)
	if err != nil {
		return nil
	}
	if _, b, err = sshString(b); err != nil { // kdf options
		return nil
	}
	if len(b) < 4 {
		return nil
	}
	b = b[4:] // number of keys
	pubBlob, _, err := sshString(b)
	if err != nil {
		return nil
	}
	alg, bits, err := sshKeyName(pubBlob)
	if err != nil {
		return nil
	}
	if string(cipher) != "none" {
		s := opensshScheme(string(cipher), string(kdf))
		f := encryptedKey(loc)
		f.Algorithm = alg
		f.Snippet = s.snippet()
		f.Description = fmt.Sprintf("Password protected SSH private key (%s, %s) in the repository", alg, s.name)
		f.Fix = "Keep private keys in a secret store, not in the repository."
		out := append(sshFindings(loc, alg, bits, "SSH private key", false), f)
		if s.weak {
			out = append(out, weakEncryption(loc, s))
		}
		return out
	}
	return sshFindings(loc, alg, bits, "SSH private key", true)
}
