package keyfiles

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

// scheme is how a private key file is password protected
type scheme struct {
	name string
	// weak: the protection can be broken today (old cipher or a password hash that is fast to guess)
	weak bool
	why  string
	//parts are the cipher and key derivation of a PBES2 scheme by name, for the CBOM inventory (Inventory)
	parts []string
}

// snippet is the snippet of a finding about a key protected this way
func (s scheme) snippet() string {
	return "encrypted private key (" + s.name + ")"
}

var pbes1 = map[string]string{
	"1.2.840.113549.1.5.1":    "PBES1 MD2 and DES",
	"1.2.840.113549.1.5.3":    "PBES1 MD5 and DES",
	"1.2.840.113549.1.5.4":    "PBES1 MD2 and RC2",
	"1.2.840.113549.1.5.6":    "PBES1 MD5 and RC2",
	"1.2.840.113549.1.5.10":   "PBES1 SHA-1 and DES",
	"1.2.840.113549.1.5.11":   "PBES1 SHA-1 and RC2",
	"1.2.840.113549.1.12.1.1": "PKCS#12 SHA-1 and 128-bit RC4",
	"1.2.840.113549.1.12.1.2": "PKCS#12 SHA-1 and 40-bit RC4",
	"1.2.840.113549.1.12.1.3": "PKCS#12 SHA-1 and 3DES",
	"1.2.840.113549.1.12.1.4": "PKCS#12 SHA-1 and two-key 3DES",
	"1.2.840.113549.1.12.1.5": "PKCS#12 SHA-1 and 128-bit RC2",
	"1.2.840.113549.1.12.1.6": "PKCS#12 SHA-1 and 40-bit RC2",
}

const (
	oidPBES2  = "1.2.840.113549.1.5.13"
	oidPBKDF2 = "1.2.840.113549.1.5.12"
	oidScrypt = "1.3.6.1.4.1.11591.4.11"
)

var pbes2Ciphers = map[string]struct {
	name string
	weak bool
}{
	"2.16.840.1.101.3.4.1.2":  {"AES-128-CBC", false},
	"2.16.840.1.101.3.4.1.22": {"AES-192-CBC", false},
	"2.16.840.1.101.3.4.1.42": {"AES-256-CBC", false},
	"2.16.840.1.101.3.4.1.6":  {"AES-128-GCM", false},
	"2.16.840.1.101.3.4.1.26": {"AES-192-GCM", false},
	"2.16.840.1.101.3.4.1.46": {"AES-256-GCM", false},
	"1.2.840.113549.3.7":      {"3DES", true},
	"1.3.14.3.2.7":            {"DES", true},
	"1.2.840.113549.3.2":      {"RC2", true},
}

var pbkdf2Hashes = map[string]string{
	"1.2.840.113549.2.7":  "SHA-1",
	"1.2.840.113549.2.8":  "SHA-224",
	"1.2.840.113549.2.9":  "SHA-256",
	"1.2.840.113549.2.10": "SHA-384",
	"1.2.840.113549.2.11": "SHA-512",
}

// pkcs8Scheme reads the scheme of an EncryptedPrivateKeyInfo; ok is false when the layout is not one it knows
func pkcs8Scheme(der []byte) (scheme, bool) {
	var info struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return scheme{}, false
	}
	return algScheme(info.Algo)
}

// algScheme reads the scheme of a password based encryption algorithm (PKCS#8, PKCS#12 encrypted data)
func algScheme(algo pkix.AlgorithmIdentifier) (scheme, bool) {
	oid := algo.Algorithm.String()
	if n, ok := pbes1[oid]; ok {
		return scheme{name: n, weak: true, why: "an old PKCS#5 v1.5 or PKCS#12 scheme whose cipher (DES, RC2, RC4 or 3DES) is weak today"}, true
	}
	if oid != oidPBES2 {
		return scheme{}, false
	}
	var p struct {
		KDF, Enc pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(algo.Parameters.FullBytes, &p); err != nil {
		return scheme{}, false
	}
	kdf, part := "", ""
	switch p.KDF.Algorithm.String() {
	case oidPBKDF2:
		var k struct {
			Salt       []byte
			Iterations int
			Rest       asn1.RawValue `asn1:"optional"`
			More       asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &k); err != nil {
			return scheme{}, false
		}
		hash := "SHA-1"
		//keyLength (INTEGER) is optional and comes before the PRF
		for _, r := range []asn1.RawValue{k.Rest, k.More} {
			var prf pkix.AlgorithmIdentifier
			if r.Tag == asn1.TagSequence {
				if _, err := asn1.Unmarshal(r.FullBytes, &prf); err == nil {
					if h, ok := pbkdf2Hashes[prf.Algorithm.String()]; ok {
						hash = h
					}
				}
			}
		}
		kdf, part = fmt.Sprintf("PBKDF2 HMAC-%s, %d rounds", hash, k.Iterations), "PBKDF2-"+strings.ReplaceAll(hash, "SHA-", "SHA")
	case oidScrypt:
		kdf, part = "scrypt", "scrypt"
	default:
		kdf = "an unknown key derivation"
	}
	c, ok := pbes2Ciphers[p.Enc.Algorithm.String()]
	if !ok {
		return scheme{name: "PBES2 " + kdf}, true
	}
	s := scheme{name: fmt.Sprintf("PBES2 %s, %s", c.name, kdf), weak: c.weak}
	if c.weak {
		s.why = c.name + " is too weak a cipher today"
	} else if part != "" {
		s.parts = []string{c.name, part}
	}
	return s, true
}

// pemScheme reads the DEK-Info header of a traditional OpenSSL key ("DES-EDE3-CBC,IV")
func pemScheme(dekInfo string) scheme {
	cipher, _, _ := strings.Cut(dekInfo, ",")
	cipher = strings.ToUpper(strings.TrimSpace(cipher))
	return scheme{name: "traditional PEM encryption, " + cipher + ", key from one MD5 round", weak: true,
		why: "the password is turned into the key with a single MD5 round, so passwords are fast to guess"}
}

// opensshScheme names the cipher of an OpenSSH private key; its bcrypt key derivation is fine
func opensshScheme(cipher, kdf string) scheme {
	s := scheme{name: cipher}
	if kdf != "" && kdf != "none" {
		s.name += " with " + kdf
	}
	switch {
	case strings.Contains(cipher, "3des"), strings.Contains(cipher, "blowfish"), strings.Contains(cipher, "arcfour"), strings.Contains(cipher, "cast128"):
		s.weak, s.why = true, cipher+" is too weak a cipher today"
	case kdf != "bcrypt":
		s.weak, s.why = true, "the key derivation is not bcrypt"
	}
	return s
}

// encryptedFindings are the findings of a password protected key: always the info finding, plus a high
// finding when the scheme is weak today
func encryptedFindings(loc model.Location, s scheme, known bool) []model.Finding {
	f := encryptedKey(loc)
	if !known {
		return []model.Finding{f}
	}
	f.Snippet = s.snippet()
	f.Description = fmt.Sprintf("Password protected private key in the repository (%s): its algorithm was not read", s.name)
	if !s.weak {
		return []model.Finding{f}
	}
	return []model.Finding{f, weakEncryption(loc, s)}
}

func weakEncryption(loc model.Location, s scheme) model.Finding {
	return model.Finding{RuleID: "key-encrypted-weak", Kind: model.KindCertificate, Location: loc, Level: model.LevelHigh, Confidence: "high",
		Algorithm: s.name, Primitive: "cipher", Snippet: "encrypted private key (" + s.name + ")",
		Description: fmt.Sprintf("Private key protected with %s: %s", s.name, s.why),
		Fix:         "Rotate the key, store it in a secret store, and if a file is needed write it again with PBES2 and AES-256 (openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000) or ssh-keygen -p."}
}
