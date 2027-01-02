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
	"io/fs"
	"math/big"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

const maxFileBytes = 1 << 20

// TooBig reports a file this scan does not read for its size
func TooBig(e fs.DirEntry) bool {
	info, err := e.Info()
	return err == nil && info.Size() > maxFileBytes
}

// Extensions read as PEM or DER.
var pemExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true, ".csr": true, ".cert": true,
	".p7b": true, ".p7c": true, ".p7": true, ".asc": true, ".gpg": true, ".pgp": true}

// Extensions reported by presence only (password protected or binary stores).
var storeExts = map[string]string{".p12": "PKCS#12 bundle", ".pfx": "PKCS#12 bundle", ".jks": "Java keystore", ".keystore": "Java keystore", ".bks": "Bouncy Castle keystore"}

// Default OpenSSH key file names, which have no extension, and the authorized keys lists.
var sshKeyNames = map[string]bool{"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true, "id_ecdsa_sk": true, "id_ed25519_sk": true,
	"authorized_keys": true, "authorized_keys2": true}

// Text files that can hold certificates and keys among other things: Kubernetes manifests and kubeconfigs, service
// accounts in JSON, environment files, CA bundles. They count as read only when they do.
var textExts = map[string]bool{".yaml": true, ".yml": true, ".json": true, ".env": true, ".txt": true}

var (
	//a copy of a key file: server.crt.old
	copySuffix = regexp.MustCompile(`\.(?:old|bak|backup|orig|save|new|\d+)$`)
	//names without an extension: deploy_key, tls-cert, ca
	keyName = regexp.MustCompile(`^(?:.*[_-])?(?:key|cert|ca|pem)$`)
	//base64 of "-----BEGIN ", the form of Kubernetes Secrets, webhooks and kubeconfigs, whatever the name of the field
	secretValue = regexp.MustCompile(`LS0tLS1CRUdJTi[A-Za-z0-9+/]{60,}={0,2}`)
)

// isText reports a file read for the keys it may hold among other text
func isText(lower string) bool {
	return textExts[filepath.Ext(lower)] && !isJWKFile(lower) || lower == ".env" || strings.HasPrefix(lower, ".env.")
}

// Options control a key file scan.
type Options struct {
	// IgnoreDirs are folder names skipped anywhere, matched case-insensitively
	IgnoreDirs []string
	// Exclude skips files and folders by their slash path relative to the root
	Exclude func(rel string, dir bool) bool
	// OnSkip is told about folders and files that could not be read
	OnSkip func(rel string, err error)
	// OnRead is told the path of every file that counts as read
	OnRead func(rel string)
	Now    time.Time
	// OnInventory is told what protects password protected key files (see Inventory); nil skips that
	OnInventory func([]model.Finding)
}

// Wanted reports whether a file name is one this scanner reads.
func Wanted(name string) bool {
	lower := copySuffix.ReplaceAllString(strings.ToLower(name), "")
	ext := filepath.Ext(lower)
	isHostKey := strings.HasPrefix(lower, "ssh_host_") && strings.HasSuffix(lower, "_key")
	return pemExts[ext] || storeExts[ext] != "" || sshKeyNames[lower] || sshKeySuffix.MatchString(lower) || isHostKey || isText(lower) || isJWKFile(lower) ||
		ext == "" && keyName.MatchString(lower)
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
		lower := copySuffix.ReplaceAllString(strings.ToLower(f.Entry.Name()), "")
		//a big lock or data file is no place for a key and not worth a warning
		if ext := filepath.Ext(lower); isText(lower) && ext != ".yaml" && ext != ".yml" || ext == ".gpg" || ext == ".pgp" || ext == ".asc" || ext == "" && keyName.MatchString(lower) {
			if TooBig(f.Entry) {
				continue
			}
		}
		if Wanted(f.Entry.Name()) {
			wanted = append(wanted, f)
		}
	}
	var out []model.Finding
	files := 0
	walk.Read(wanted, maxFileBytes, opts.OnSkip, func(f walk.File, content []byte) {
		content = walk.Decode(content)
		fs := File(f.Rel, content, opts.Now)
		//a text file counts only when it holds a certificate or key
		if lower := strings.ToLower(f.Entry.Name()); len(fs) == 0 && (isText(lower) || filepath.Ext(lower) == ".json" || filepath.Ext(lower) == "") {
			return
		}
		files++
		if opts.OnRead != nil {
			opts.OnRead(f.Rel)
		}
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
	lower := copySuffix.ReplaceAllString(strings.ToLower(filepath.Base(rel)), "")
	ext := filepath.Ext(lower)
	if isText(lower) {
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
	if ext == ".p7b" || ext == ".p7c" || ext == ".p7" {
		return pkcs7(model.Location{Path: rel, Line: 1}, content, now)
	}
	if ext == ".gpg" || ext == ".pgp" {
		return pgpKey(model.Location{Path: rel, Line: 1}, content)
	}
	if ext == ".der" || ext == ".cer" || ext == ".cert" || ext == ".crt" || ext == ".key" {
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
	var g grader
	eachPEM(content, func(block *pem.Block, line int) {
		if block.Type == "CERTIFICATE" || block.Type == "PUBLIC KEY" {
			g.add(model.Location{Path: rel, Line: line}, block, now)
		}
	})
	//a made up block in code is no certificate
	return slices.DeleteFunc(g.findings(), func(f model.Finding) bool { return f.RuleID == "cert-unreadable" })
}

// grader grades the PEM blocks of one file, the same block only once: compose files and charts repeat one key many times
type grader struct {
	out  []model.Finding
	seen map[string]*repeat
}

type repeat struct{ from, to, more int }

func (g *grader) add(loc model.Location, b *pem.Block, now time.Time) {
	if g.seen == nil {
		g.seen = map[string]*repeat{}
	}
	k := b.Type + "\x00" + string(b.Bytes)
	if r := g.seen[k]; r != nil {
		r.more++
		return
	}
	from := len(g.out)
	g.out = append(g.out, pemBlock(loc, b, now)...)
	g.seen[k] = &repeat{from: from, to: len(g.out)}
}

func (g *grader) findings() []model.Finding {
	for _, r := range g.seen {
		if r.more == 0 {
			continue
		}
		times := "once more"
		if r.more > 1 {
			times = strconv.Itoa(r.more) + " more times"
		}
		for i := r.from; i < r.to; i++ {
			g.out[i].Description = strings.TrimSuffix(g.out[i].Description, ".") + ". The same one is in this file " + times + "."
		}
	}
	return g.out
}

// TestName matches "test" or "tests" as a word of a file name: test-crypto.c, license-key-test.txt, not attest.txt
var TestName = regexp.MustCompile(`(?i)(^|[-_.])tests?([-_.]|$)`)

var apiDescription = regexp.MustCompile(`^\s*(?:#[^\n]*\s+)*(?:\{\s*)?"?(?:swagger|openapi)"?\s*:`)

// onlyExample reports a text file whose keys are nobody's: data of tests, the description of an API, a page of documentation
func onlyExample(rel string, content []byte) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	dir, name := path.Split(lower)
	ext := path.Ext(name)
	if ext != ".yaml" && ext != ".yml" && TestName.MatchString(name) {
		return true
	}
	if ext == ".txt" && (strings.HasPrefix(dir, "doc/") || strings.HasPrefix(dir, "docs/") || strings.Contains(dir, "/doc/") || strings.Contains(dir, "/docs/")) {
		return true
	}
	return apiDescription.Match(content[:min(len(content), 4096)])
}

// secretFile grades the certificates and keys in a text file: PEM blocks and base64 of them, at the line of each
func secretFile(rel string, content []byte, now time.Time) []model.Finding {
	if onlyExample(rel, content) {
		return nil
	}
	var g grader
	eachPEM(content, func(block *pem.Block, line int) {
		g.add(model.Location{Path: rel, Line: line}, block, now)
	})
	line, counted := 1, 0
	for _, m := range secretValue.FindAllIndex(content, -1) {
		text, err := base64.StdEncoding.DecodeString(string(content[m[0]:m[1]]))
		if err != nil {
			continue
		}
		line += bytes.Count(content[counted:m[0]], []byte("\n"))
		counted = m[0]
		eachPEM(text, func(block *pem.Block, _ int) {
			g.add(model.Location{Path: rel, Line: line}, block, now)
		})
	}
	return g.findings()
}

func pemFile(rel string, content []byte, now time.Time) []model.Finding {
	var g grader
	eachPEM(content, func(block *pem.Block, line int) {
		g.add(model.Location{Path: rel, Line: line}, block, now)
	})
	return g.findings()
}

var (
	pemBegin = []byte("-----BEGIN ")
	pemEnd   = regexp.MustCompile(`-----END [A-Z0-9 .]+-----`)
	//what ends a row of a block in a source file: a quote and a plus or comma, or a lone backslash
	pemTail = regexp.MustCompile(`["'` + "`" + `]\s*[+,;.\\)]*$|\\$`)
)

// eachPEM calls fn for every PEM block in content with the line it starts on. A block may be indented (YAML), have
// \n written out (JSON, .env) or its lines in quotes; a damaged one is left out and the next ones are read.
func eachPEM(content []byte, fn func(block *pem.Block, line int)) {
	line, counted := 1, 0
	for pos := 0; ; {
		start := bytes.Index(content[pos:], pemBegin)
		if start < 0 {
			return
		}
		start += pos
		line += bytes.Count(content[counted:start], []byte("\n"))
		counted = start
		pos = start + len(pemBegin)
		end := pemEnd.FindIndex(content[pos:min(len(content), pos+maxFileBytes)])
		if end == nil {
			return
		}
		//the next block starts before this one ends
		if next := bytes.LastIndex(content[pos:pos+end[0]], pemBegin); next >= 0 {
			pos += next
			continue
		}
		rows := strings.Split(string(content[start:pos+end[1]]), "\n")
		for i, l := range rows {
			//a row of a source file: "MII...\n" + or 'MII...' \
			l = pemTail.ReplaceAllString(strings.TrimSpace(l), "")
			rows[i] = strings.TrimLeft(l, "\"'`")
		}
		lines := strings.Split(strings.NewReplacer(`\r`, "", `\n`, "\n").Replace(strings.Join(rows, "\n")), "\n")
		for i, l := range lines {
			l = strings.Trim(strings.TrimSpace(l), "\"'`")
			//the checksum line of OpenPGP
			if len(l) == 5 && l[0] == '=' {
				l = ""
			}
			lines[i] = l
		}
		if block, _ := pem.Decode([]byte(strings.Join(lines, "\n") + "\n")); block != nil {
			pos += end[1]
			fn(block, line)
		}
	}
}

func pemBlock(loc model.Location, b *pem.Block, now time.Time) []model.Finding {
	switch b.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		return certificate(loc, b.Bytes, "certificate", now)
	case "PKCS7", "CMS":
		return pkcs7(loc, b.Bytes, now)
	case "PGP PUBLIC KEY BLOCK", "PGP PRIVATE KEY BLOCK":
		return pgpKey(loc, b.Bytes)
	case "DH PARAMETERS", "X9.42 DH PARAMETERS":
		return dhParams(loc, b.Bytes)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		r, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil || r.PublicKey == nil {
			alg, bits := spkiKey(innerSPKI(b.Bytes))
			return certs.KeyGradeFindings(alg, bits, loc, "certificate request")
		}
		return certs.KeyFindings(r.PublicKey, loc, "certificate request", false)
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			alg, bits := spkiKey(b.Bytes)
			return certs.KeyGradeFindings(alg, bits, loc, "public key")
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
			alg, bits := pkcs8Key(b.Bytes)
			if alg == "" && b.Type == "EC PRIVATE KEY" {
				alg = sec1AlgName(b.Bytes)
			}
			if alg == "DSA" {
				return []model.Finding{dsa(loc), certs.PrivateKeyFinding(loc, "DSA", "private key")}
			}
			if alg != "" {
				return append(certs.KeyGradeFindings(alg, bits, loc, "private key"), certs.PrivateKeyFinding(loc, alg, "private key"))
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
	if _, err := x509.ParseCertificate(der); err == nil {
		return certificate(loc, der, "certificate", now)
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		return certs.KeyFindings(k, loc, "public key", false)
	}
	for _, t := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"} {
		if pub, err := privatePublic(t, der); err == nil {
			return certs.KeyFindings(pub, loc, "private key", true)
		}
	}
	if alg, bits := spkiKey(der); alg != "" {
		return certs.KeyGradeFindings(alg, bits, loc, "public key")
	}
	if alg, bits := pkcs8Key(der); alg != "" {
		return append(certs.KeyGradeFindings(alg, bits, loc, "private key"), certs.PrivateKeyFinding(loc, alg, "private key"))
	}
	if s, ok := pkcs8Scheme(der); ok {
		return encryptedFindings(loc, s, ok)
	}
	if spki := innerSPKI(der); spki != nil {
		return certificate(loc, der, "certificate", now)
	}
	return nil
}

// certificate grades a certificate, also one Go does not parse: on a curve it does not know (secp256k1, Brainpool),
// with an RSA-PSS or Ed448 key, or with OpenSSL's trust settings behind it
func certificate(loc model.Location, der []byte, what string, now time.Time) []model.Finding {
	var first asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &first); err == nil && len(rest) > 0 {
		der = first.FullBytes
	}
	c, err := x509.ParseCertificate(der)
	if err == nil && c.PublicKey != nil {
		return certs.FileFindings(c, loc, what, now)
	}
	var out []model.Finding
	spki := innerSPKI(der)
	if err == nil {
		out = certs.FileFindings(c, loc, what, now)
		spki = c.RawSubjectPublicKeyInfo
	}
	alg, bits := spkiKey(spki)
	if graded := certs.KeyGradeFindings(alg, bits, loc, what); len(graded) > 0 {
		return append(out, graded...)
	}
	return append(out, model.Finding{RuleID: "cert-unreadable", Kind: model.KindCertificate, Location: loc, Level: model.LevelInfo, Confidence: "high",
		Algorithm: "unknown", Snippet: "certificate",
		Description: "Certificate whose key could not be read: it is not graded",
		Fix:         "Look at it with openssl x509 -in FILE -noout -text."})
}

// pkcs7 grades the certificates of a .p7b bundle
func pkcs7(loc model.Location, der []byte, now time.Time) []model.Finding {
	var info struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil
	}
	var signed asn1.RawValue
	if _, err := asn1.Unmarshal(info.Content.FullBytes, &signed); err != nil {
		return nil
	}
	if signed.Class == asn1.ClassContextSpecific {
		if _, err := asn1.Unmarshal(signed.Bytes, &signed); err != nil {
			return nil
		}
	}
	var out []model.Finding
	for rest := signed.Bytes; len(rest) > 0; {
		var v asn1.RawValue
		next, err := asn1.Unmarshal(rest, &v)
		if err != nil {
			break
		}
		rest = next
		if v.Class != asn1.ClassContextSpecific || v.Tag != 0 {
			continue
		}
		for certsLeft := v.Bytes; len(certsLeft) > 0; {
			var c asn1.RawValue
			if certsLeft, err = asn1.Unmarshal(certsLeft, &c); err != nil {
				break
			}
			out = append(out, certificate(loc, c.FullBytes, "certificate", now)...)
		}
	}
	return out
}

// pgpAlgorithms are the public key algorithms of OpenPGP (RFC 9580)
var pgpAlgorithms = map[byte]string{1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA",
	25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448", 30: "ML-DSA-65 with Ed25519", 31: "ML-DSA-87 with Ed448"}

// pgpKey names the first key of an OpenPGP key file. It is shown, not graded: key files of others (package signing keys)
// are common in repositories.
func pgpKey(loc model.Location, b []byte) []model.Finding {
	if len(b) < 3 || b[0]&0x80 == 0 {
		return nil
	}
	tag, head := b[0]>>2&0x0f, 0
	if b[0]&0x40 != 0 {
		tag = b[0] & 0x3f
		switch {
		case b[1] < 192:
			head = 2
		case b[1] < 224:
			head = 3
		default:
			head = 6
		}
	} else {
		head = []int{2, 3, 5, 1}[b[0]&3]
	}
	private := tag == 5
	if tag != 6 && !private || len(b) < head+8 {
		return nil
	}
	version, rest := b[head], b[head+5:]
	if version == 3 {
		rest = b[head+7:]
	}
	alg, bits := pgpAlgorithms[rest[0]], 0
	if alg == "" {
		return nil
	}
	if version < 6 && (alg == "RSA" || alg == "DSA" || alg == "ElGamal") && len(rest) > 2 {
		bits = int(binary.BigEndian.Uint16(rest[1:3]))
	}
	what := "PGP public key"
	if private {
		what = "PGP private key"
	}
	f := model.Finding{RuleID: "key-pgp", Kind: model.KindCertificate, Location: loc, Level: model.LevelInfo, Confidence: "high",
		Algorithm: alg, Primitive: "signature", KeySize: bits, Snippet: what,
		Description: what + " (" + alg + "): shown, not graded",
		Fix:         "For a key of your own, plan one with ML-DSA once your OpenPGP software has it (RFC 9580 and the post-quantum draft); replace RSA under 2048 bits and DSA now."}
	if private {
		f.Description = "PGP private key (" + alg + ") in the repository; if it has no password, anyone with read access has the key"
		f.Fix = "Move the key to a secret store and replace it if it was ever public."
	}
	return []model.Finding{f}
}

// innerSPKI cuts the public key out of a certificate or a certificate request; nil when der is neither
func innerSPKI(der []byte) []byte {
	var outer, body asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil || outer.Tag != asn1.TagSequence {
		return nil
	}
	if _, err := asn1.Unmarshal(outer.Bytes, &body); err != nil || body.Tag != asn1.TagSequence {
		return nil
	}
	//the key is the last sequence of an algorithm and a bit string
	rest := body.Bytes
	for len(rest) > 0 {
		var v asn1.RawValue
		next, err := asn1.Unmarshal(rest, &v)
		if err != nil {
			return nil
		}
		var k struct {
			Algo pkix.AlgorithmIdentifier
			Key  asn1.BitString
		}
		if v.Tag == asn1.TagSequence && v.Class == asn1.ClassUniversal {
			if _, err := asn1.Unmarshal(v.FullBytes, &k); err == nil && len(k.Key.Bytes) > 0 {
				return v.FullBytes
			}
		}
		rest = next
	}
	return nil
}

// dhParams grades a file of openssl dhparam: the group a server offers for DHE
func dhParams(loc model.Location, der []byte) []model.Finding {
	var p struct{ P, G *big.Int }
	if _, err := asn1.Unmarshal(der, &p); err != nil || p.P == nil {
		return nil
	}
	bits := p.P.BitLen()
	f := model.Finding{RuleID: "key-dh-params", Kind: model.KindCertificate, Location: loc, Level: model.LevelInfo, Confidence: "high",
		Algorithm: "DH", Primitive: "key-agreement", KeySize: bits, Snippet: "DH parameters",
		Description: fmt.Sprintf("Diffie-Hellman parameters with %d bits: only clients that take a classic DHE cipher suite use them", bits),
		Fix:         "Nothing to do while clients can pick X25519MLKEM768; remove the file with the last DHE cipher suite."}
	if model.WeakKeySize("DH", bits) || bits < 2048 {
		f.Level = model.LevelHigh
		f.Description = fmt.Sprintf("Diffie-Hellman parameters with %d bits: under 2048 bits they are weak today (Logjam)", bits)
		f.Fix = "Use a group of RFC 7919 with at least 3072 bits (openssl dhparam, ffdhe3072) or remove the DHE cipher suites, and offer X25519MLKEM768 first."
	}
	return []model.Finding{f}
}

// rsaBits is the size of an RSA modulus in a PKCS#1 public or private key
func rsaBits(der []byte, private bool) int {
	if private {
		var k struct {
			V    int
			N, E *big.Int
		}
		if _, err := asn1.Unmarshal(der, &k); err != nil || k.N == nil {
			return 0
		}
		return k.N.BitLen()
	}
	var k struct{ N, E *big.Int }
	if _, err := asn1.Unmarshal(der, &k); err != nil || k.N == nil {
		return 0
	}
	return k.N.BitLen()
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

// spkiKey names the algorithm and size of a public key Go cannot parse
func spkiKey(der []byte) (alg string, bits int) {
	var k struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return "", 0
	}
	return keyOf(k.Algo, k.Key.Bytes, false)
}

// keyOf names a key by its AlgorithmIdentifier
func keyOf(algo pkix.AlgorithmIdentifier, key []byte, private bool) (alg string, bits int) {
	switch oid := algo.Algorithm.String(); oid {
	case ecPublicKeyOID:
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(algo.Parameters.FullBytes, &curve); err != nil {
			return "ECDSA (curve written out)", 0
		}
		return ecCurveAlg(curve.String()), 0
	case rsaPSSOID, rsaOAEPOID:
		return "RSA", rsaBits(key, private)
	default:
		return oidAlgName(oid), 0
	}
}

// keys bound to one RSA scheme; Go reads only the plain ones
const (
	rsaPSSOID  = "1.2.840.113549.1.1.10"
	rsaOAEPOID = "1.2.840.113549.1.1.7"
)

// dsaOID is id-dsa: Go parses no DSA private keys, so a PKCS#8 DSA key is named by its OID
const dsaOID = "1.2.840.10040.4.1"

// pkcs8Key names the algorithm and size of a PKCS#8 key Go cannot parse
func pkcs8Key(der []byte) (alg string, bits int) {
	var k struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return "", 0
	}
	return keyOf(k.Algo, k.Key, true)
}

// id-ecPublicKey, and the named curves Go does not parse (it knows only the NIST P curves)
const ecPublicKeyOID = "1.2.840.10045.2.1"

var otherCurves = map[string]string{
	"1.3.132.0.10":          "secp256k1",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
	"1.2.840.10045.3.1.7":   "P-256",
	"1.3.132.0.34":          "P-384",
	"1.3.132.0.35":          "P-521",
	"1.3.132.0.33":          "P-224",
	"1.2.840.10045.3.1.1":   "P-192",
}

func ecCurveAlg(oid string) string {
	if c, ok := otherCurves[oid]; ok {
		return "ECDSA " + c
	}
	return "ECDSA (curve " + oid + ")"
}

// sec1AlgName names an EC PRIVATE KEY (SEC 1) on a curve Go does not parse, from its curve OID
func sec1AlgName(der []byte) string {
	var k struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil || len(k.Curve) == 0 {
		return ""
	}
	return ecCurveAlg(k.Curve.String())
}

func oidAlgName(oid string) string {
	switch oid {
	case dsaOID:
		return "DSA"
	case "1.3.101.110":
		return "X25519"
	case "1.3.101.111":
		return "X448"
	case "1.3.101.112":
		return "Ed25519"
	case "1.3.101.113":
		return "Ed448"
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
