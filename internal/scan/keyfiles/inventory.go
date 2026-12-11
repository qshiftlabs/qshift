package keyfiles

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"path/filepath"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

const (
	oidData          = "1.2.840.113549.1.7.1"
	oidEncryptedData = "1.2.840.113549.1.7.6"
	oidShroudedKey   = "1.2.840.113549.1.12.10.1.2"
)

// hashes of a PKCS#12 MAC by digest OID
var macHashes = map[string]string{
	"1.3.14.3.2.26":          "SHA1",
	"2.16.840.1.101.3.4.2.1": "SHA256",
	"2.16.840.1.101.3.4.2.2": "SHA384",
	"2.16.840.1.101.3.4.2.3": "SHA512",
}

// Inventory lists the cipher, key derivation and MAC that protect a password protected key file (PKCS#8
// PBES2, PKCS#12), for the CBOM: they are fine to keep, so they are not findings. Weak schemes are
// findings of their own (key-encrypted-weak) and are not listed.
func Inventory(rel string, content []byte) []model.Finding {
	var names []string
	add := func(s scheme, ok bool) {
		if ok && !s.weak {
			names = append(names, s.parts...)
		}
	}
	switch ext := strings.ToLower(filepath.Ext(rel)); {
	case ext == ".p12" || ext == ".pfx":
		mac := pkcs12Names(content, add)
		names = append(names, mac...)
	case bytes.Contains(content, []byte("-----BEGIN "+"ENCRYPTED PRIVATE KEY-----")):
		for rest := content; ; {
			b, next := pem.Decode(rest)
			if b == nil {
				break
			}
			rest = next
			if b.Type == "ENCRYPTED PRIVATE KEY" {
				add(pkcs8Scheme(b.Bytes))
			}
		}
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		prim := "kdf"
		switch {
		case strings.HasPrefix(n, "AES"):
			prim = "block-cipher"
		case strings.HasPrefix(n, "HMAC"):
			prim = "mac"
		}
		out = append(out, model.Finding{RuleID: "inv-key-protection", Kind: model.KindCertificate, Location: model.Location{Path: rel, Line: 1},
			Algorithm: n, Primitive: prim, Level: model.LevelOK, Description: "protects the private key in this file"})
	}
	return out
}

// pkcs12Names reads the schemes of the encrypted parts and shrouded keys of a PKCS#12 file (add
// collects them), and returns the MAC by name; nothing when the layout is not one it knows
func pkcs12Names(der []byte, add func(scheme, bool)) []string {
	var pfx struct {
		Version  int
		AuthSafe contentInfo
		MacData  struct {
			Mac struct {
				Algo   pkix.AlgorithmIdentifier
				Digest []byte
			}
			Salt       []byte
			Iterations int `asn1:"optional,default:1"`
		} `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(der, &pfx); err != nil || pfx.AuthSafe.ContentType.String() != oidData {
		return nil
	}
	var data []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &data); err != nil {
		return nil
	}
	var safe []contentInfo
	if _, err := asn1.Unmarshal(data, &safe); err != nil {
		return nil
	}
	for _, ci := range safe {
		switch ci.ContentType.String() {
		case oidEncryptedData:
			var ed struct {
				Version int
				Info    struct {
					ContentType asn1.ObjectIdentifier
					Algo        pkix.AlgorithmIdentifier
					Content     asn1.RawValue `asn1:"optional,tag:0"`
				}
			}
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err == nil {
				add(algScheme(ed.Info.Algo))
			}
		case oidData:
			var bags []byte
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &bags); err != nil {
				continue
			}
			var list []struct {
				ID    asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"tag:0,explicit"`
				Attrs asn1.RawValue `asn1:"optional"`
			}
			if _, err := asn1.Unmarshal(bags, &list); err != nil {
				continue
			}
			for _, b := range list {
				if b.ID.String() == oidShroudedKey {
					add(pkcs8Scheme(b.Value.Bytes))
				}
			}
		}
	}
	if h, ok := macHashes[pfx.MacData.Mac.Algo.Algorithm.String()]; ok {
		return []string{"HMAC-" + h}
	}
	return nil
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}
