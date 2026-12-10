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
	{"Ed25519", regexp.MustCompile(`(?i)ed25519`), []string{"Ed25519", "EdDSA"}},
	{"Ed448", regexp.MustCompile(`(?i)ed448`), []string{"Ed448", "EdDSA"}},
	{"X25519", regexp.MustCompile(`(?i)x25519`), []string{"X25519", "XDH", "ECDH"}},
	{"X448", regexp.MustCompile(`(?i)x448`), []string{"X448", "XDH"}},
	{"ECDSA", regexp.MustCompile(`(?i)ecdsa`), []string{"ECDSA", "EC"}},
	{"ECDH", regexp.MustCompile(`(?i)ecdh`), []string{"ECDH", "EC"}},
	{"EC", regexp.MustCompile(`(?i)(^|[^a-z])ec([^a-z]|$)|secp\d|prime256v1|(^|[^a-z])p-?(256|384|521)([^0-9]|$)|elliptic`), []string{"EC"}},
	{"RSA", regexp.MustCompile(`(?i)rsa`), []string{"RSA"}},
	{"DSA", regexp.MustCompile(`(?i)(^|[^a-z]|with)dsa`), []string{"DSA"}},
	{"DH", regexp.MustCompile(`(?i)(^|[^a-z])dh([^a-z]|$)|diffie`), []string{"DH"}},
	{"MD5", regexp.MustCompile(`(?i)md5`), []string{"MD5"}},
	{"SHA-1", regexp.MustCompile(`(?i)sha[-_]?1([^0-9]|$)`), []string{"SHA-1"}},
	{"3DES", regexp.MustCompile(`(?i)desede|triple_?des|3des|des[-_]?ede|des[-_]?cbc3`), []string{"3DES"}},
	{"DES", regexp.MustCompile(`(?i)(^|[^a-z0-9])des([^a-z0-9]|$)`), []string{"DES"}},
	{"RC4", regexp.MustCompile(`(?i)rc4|arcfour`), []string{"RC4"}},
	{"RC2", regexp.MustCompile(`(?i)rc2`), []string{"RC2"}},
	{"Blowfish", regexp.MustCompile(`(?i)blowfish`), []string{"Blowfish"}},
}

var (
	tls10Re = regexp.MustCompile(`(?i)TLS1_VERSION|VersionTLS10|TLSv1([^._0-9]|$)|TLSv1[._]0|TLS_?1[._]0|Tls10|PROTOCOL_TLSv1([^_]|$)`)
	tls11Re = regexp.MustCompile(`(?i)TLS1_1_VERSION|VersionTLS11|TLSv1[._]1|TLS_?1[._]1|Tls11`)
)

// a more specific name hides the general one it was also matched as
var hides = map[string][]string{"3DES": {"DES"}, "ECDSA": {"EC"}, "ECDH": {"EC"}, "X25519": {"ECDH", "EC"}}

var pqFams = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ML-KEM", regexp.MustCompile(`(?i)ml[-_]?kem[-_]?(512|768|1024)?`)},
	{"ML-DSA", regexp.MustCompile(`(?i)ml[-_]?dsa[-_]?(44|65|87)?`)},
}

// narrowPQ turns "ML-KEM-1024 or ML-DSA-87" into the one the line uses, with its parameter set when the line shows it
func narrowPQ(group, line string) string {
	hit, name, set := "", "", ""
	for _, alt := range strings.Split(group, " or ") {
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
	//only a parameter set the rule itself lists, e.g. 44 in "ML-DSA-44/65"
	if set != "" && strings.Contains(hit, set) {
		return name + "-" + set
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
	for _, o := range strings.Split(group, "/") {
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
