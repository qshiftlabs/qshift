package source

import (
	"regexp"
	"strings"
)

// a name the matched line can show, and the rule group options it may stand for
type namedAlg struct {
	name    string
	re      *regexp.Regexp
	options []string
}

var namedAlgs = []namedAlg{
	//NaCl wrappers: PyNaCl SigningKey / PrivateKey.generate() / Box, tweetnacl and swift-sodium sign / box key pairs
	{"Ed25519", regexp.MustCompile(`(?i)ed25519|crypto_sign|signing\.signingkey|(^|[^\w.])signingkey(\s*\(|\.generate)|(^|[^a-z])sign\.keypair`), []string{"Ed25519", "EdDSA"}},
	{"X25519", regexp.MustCompile(`(?i)(^|[^a-z])(sealed)?box([^a-z]|$)|(^|[^\w])privatekey\.generate\s*\(`), []string{"X25519", "XDH"}},
	{"Ed448", regexp.MustCompile(`(?i)ed448`), []string{"Ed448", "EdDSA"}},
	{"EdDSA", regexp.MustCompile(`(?i)eddsa`), []string{"EdDSA"}},
	{"X25519", regexp.MustCompile(`(?i)x25519|curve25519|montgomery|crypto_box|crypto_kx|crypto_scalarmult`), []string{"X25519", "XDH", "ECDH", "ECIES"}},
	{"X448", regexp.MustCompile(`(?i)x448`), []string{"X448", "XDH"}},
	{"ECDSA", regexp.MustCompile(`(?i)ecdsa|(^|[^a-z])es(256|384|512)([^0-9]|$)`), []string{"ECDSA", "EC", "ECC"}},
	{"ECDH", regexp.MustCompile(`(?i)ecdh`), []string{"ECDH", "EC", "ECC"}},
	{"EC", regexp.MustCompile(`(?i)(^|[^a-z])ec([^a-z]|$)|secp\d|prime256v1|(^|[^a-z])p-?(256|384|521)([^0-9]|$)|elliptic|(^|[^a-z])ec(keypair|key|privatekey|publickey|parameterspec|genparameterspec|point|curve|domainparameters)`), []string{"EC", "ECC"}},
	{"RSA", regexp.MustCompile(`(?i)rsa|pkcs1encoding|x931signer|(^|[^a-z])[rp]s(256|384|512)([^0-9]|$)`), []string{"RSA"}},
	{"DSA", regexp.MustCompile(`(?i)(^|[^a-z]|with)dsa`), []string{"DSA"}},
	{"DH", regexp.MustCompile(`(?i)(^|[^a-z])dh([^a-z]|$)|diffie|(^|[^a-z])dhparametersgenerator`), []string{"DH"}},
	{"BN254", regexp.MustCompile(`(?i)bn_?254|bn_?128|bn256`), []string{"BN254"}},
	{"BLS12-381", regexp.MustCompile(`(?i)bls12_?381|eip2537`), []string{"BLS12-381"}},
	{"Groth16", regexp.MustCompile(`(?i)groth16`), []string{"Groth16"}},
	{"FFLONK", regexp.MustCompile(`(?i)fflonk`), []string{"FFLONK"}},
	{"PLONK", regexp.MustCompile(`(?i)(^|[^a-z])plonk`), []string{"PLONK"}},
	{"MD5", regexp.MustCompile(`(?i)md5`), []string{"MD5"}},
	{"MD4", regexp.MustCompile(`(?i)md4`), []string{"MD4"}},
	{"MD2", regexp.MustCompile(`(?i)md2`), []string{"MD2"}},
	{"SHA-1", regexp.MustCompile(`(?i)sha[-_]?1([^0-9]|$)`), []string{"SHA-1"}},
	{"3DES", regexp.MustCompile(`(?i)desede|triple_?des|3des|des3|des[-_]?ede|des[-_]?cbc3`), []string{"3DES"}},
	{"DES", regexp.MustCompile(`(?i)(^|[^a-z0-9])des([^a-z0-9]|$|engine)`), []string{"DES"}},
	{"RC4", regexp.MustCompile(`(?i)rc4|arcfour`), []string{"RC4"}},
	{"RC2", regexp.MustCompile(`(?i)rc2`), []string{"RC2"}},
	{"Blowfish", regexp.MustCompile(`(?i)blowfish`), []string{"Blowfish"}},
	{"CAST5", regexp.MustCompile(`(?i)cast5`), []string{"CAST5"}},
	{"IDEA", regexp.MustCompile(`IDEA`), []string{"IDEA"}},
	{"Skipjack", regexp.MustCompile(`(?i)skipjack`), []string{"Skipjack"}},
	{"XTEA", regexp.MustCompile(`XTEA`), []string{"XTEA"}},
	{"TEA", regexp.MustCompile(`\bTEA`), []string{"TEA"}},
	{"RC5", regexp.MustCompile(`RC5`), []string{"RC5"}},
	{"SEED", regexp.MustCompile(`SEED`), []string{"SEED"}},
	{"EC-KCDSA", regexp.MustCompile(`(?i)ec-?kcdsa`), []string{"EC-KCDSA"}},
	{"KCDSA", regexp.MustCompile(`(?i)kcdsa`), []string{"KCDSA"}},
	{"HAETAE", regexp.MustCompile(`(?i)haetae`), []string{"HAETAE"}},
	{"AIMer", regexp.MustCompile(`(?i)aimer`), []string{"AIMer"}},
	{"SMAUG-T", regexp.MustCompile(`(?i)smaug`), []string{"SMAUG-T"}},
	{"NTRU+", regexp.MustCompile(`(?i)ntruplus`), []string{"NTRU+"}},
	{"Falcon", regexp.MustCompile(`(?i)falcon|fn[-_]?dsa`), []string{"Falcon"}},
	{"SPHINCS+", regexp.MustCompile(`(?i)sphincs|slh[-_]?dsa`), []string{"SPHINCS+"}},
}

// a qualifier after the names, as in "RSA/ECDSA (JWT)"
var qualifierRe = regexp.MustCompile(`\s+\([^()]*\)$`)

var (
	tls10Re = regexp.MustCompile(`(?i)TLS1_VERSION|VersionTLS10|TLSv1([^._0-9]|$)|TLSv1[._]0|TLS_?1[._]0|Tls10|PROTOCOL_TLSv1([^_]|$)`)
	tls11Re = regexp.MustCompile(`(?i)TLS1_1_VERSION|VersionTLS11|TLSv1[._]1|TLS_?1[._]1|Tls11`)
)

// a more specific name hides the general one it was also matched as
var hides = map[string][]string{"3DES": {"DES"}, "ECDSA": {"EC"}, "ECDH": {"EC"}, "X25519": {"ECDH", "EC"}, "Ed25519": {"EdDSA"}, "Ed448": {"EdDSA"}, "EC-KCDSA": {"KCDSA"}}

var pqFams = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ML-KEM", regexp.MustCompile(`(?i)ml[-_]?kem[-_]?(512|768|1024)?`)},
	{"ML-DSA", regexp.MustCompile(`(?i)ml[-_]?dsa[-_]?(44|65|87)?`)},
}

// parameter sets below the CNSA 2.0 ones
var belowSets = map[string]bool{"512": true, "768": true, "44": true, "65": true}

// pqAlts splits "ML-KEM-768/ML-DSA-65" or "ML-KEM-512/768 or ML-DSA-44/65" into its algorithms; a part that
// is only a number belongs to the one before it
func pqAlts(group string) []string {
	var out []string
	for _, alt := range strings.Split(group, " or ") {
		for _, p := range strings.Split(alt, "/") {
			if len(out) > 0 && strings.Trim(p, "0123456789") == "" {
				out[len(out)-1] += "/" + p
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

// narrowPQ turns "ML-KEM-1024 or ML-DSA-87" into the one the line uses, with its parameter set when the line shows it
func narrowPQ(group, line string) string {
	hit, name, set := "", "", ""
	for _, alt := range pqAlts(group) {
		fam := -1
		for i, f := range pqFams {
			if strings.Contains(alt, f.name) {
				if fam >= 0 {
					fam = -2
					break
				}
				fam = i
			}
		}
		if fam < 0 {
			continue
		}
		m := pqFams[fam].re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if hit != "" {
			return group
		}
		hit, name, set = alt, pqFams[fam].name, m[1]
	}
	if hit == "" {
		return group
	}
	//only a parameter set the rule itself lists, e.g. 44 in "ML-DSA-44/65", or for a rule about the sets below
	//CNSA 2.0 another of those
	if set != "" && (strings.Contains(hit, set) || belowSets[set] && belowSets[hit[strings.LastIndex(hit, "-")+1:]]) {
		return name + "-" + set
	}
	if set != "" && !strings.Contains(hit, set) {
		return group
	}
	return hit
}

// narrowAlgorithm turns a rule group like "MD5/SHA-1" into the one algorithm the matched line names, if it names exactly one
func narrowAlgorithm(group, line string) string {
	if strings.Contains(group, " or ") {
		return narrowPQ(group, line)
	}
	if !strings.Contains(group, "/") {
		return group
	}
	if strings.HasPrefix(group, "ML-KEM-") || strings.HasPrefix(group, "ML-DSA-") {
		return narrowPQ(group, line)
	}
	if group == "TLS 1.0/1.1" {
		v10, v11 := tls10Re.MatchString(line), tls11Re.MatchString(line)
		switch {
		case v10 && !v11:
			return "TLS 1.0"
		case v11 && !v10:
			return "TLS 1.1"
		case v10 && v11:
			return "TLS 1.0, TLS 1.1"
		}
		return group
	}
	opts := map[string]bool{}
	for _, o := range strings.Split(qualifierRe.ReplaceAllString(group, ""), "/") {
		opts[o] = true
	}
	found := map[string]bool{}
	for _, a := range namedAlgs {
		if !a.re.MatchString(line) {
			continue
		}
		for _, o := range a.options {
			if opts[o] {
				found[a.name] = true
				break
			}
		}
	}
	for name := range found {
		for _, h := range hides[name] {
			delete(found, h)
		}
	}
	if len(found) != 1 {
		return group
	}
	for name := range found {
		return name
	}
	return group
}
