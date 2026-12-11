package source

import (
	"regexp"
	"strings"
)

// names an inventory rule group can stand for: each reads the algorithms of its family the matched text
// names; bare is the name used when the text names none and the rule has only that family, "" to list nothing
var inventoryFamilies = map[string]struct {
	names func(text string) []string
	bare  string
}{
	"AES":               {aesNames, "AES"},
	"ChaCha20-Poly1305": {chachaNames, "ChaCha20-Poly1305"},
	"SHA-2":             {func(t string) []string { return matchNames(sha2Re, t, "SHA-") }, ""},
	"SHA-3":             {sha3Names, ""},
	"HMAC":              {func(t string) []string { return withHash("HMAC", t) }, "HMAC"},
	"PBKDF2":            {func(t string) []string { return withHash("PBKDF2", t) }, "PBKDF2"},
	"BLAKE2":            {func(t string) []string { return matchNames(blake2Re, strings.ToLower(t), "BLAKE2") }, ""},
	"TLS":               {tlsNames, ""},
}

var (
	aesRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])aes[-_/]?(128|192|256)?[-_/]?(gcm|cbc|ctr|ecb|cfb8|cfb|ofb|ccm|xts|siv|ocb)?(?:[^a-z]|$)`)
	//key size named apart: AesGcm.with256bits() (Dart cryptography)
	aesBitsRe = regexp.MustCompile(`\bwith(128|192|256)bits\b`)
	aesModeRe = regexp.MustCompile(`\b(?:modes\.|CipherMode\.|MODE_|cipher\.New|AES\.|blockMode:\s*)(GCM|CBC|CTR|ECB|CFB8|CFB|OFB|CCM|XTS)(?:Encrypter|Decrypter)?\b`)
	chachaRe  = regexp.MustCompile(`(?i)(x?)chacha20(?:[-_.]?(poly1305))?`)
	sha2Re    = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])sha[-_]?(?:2[-_])?(224|256|384|512(?:[-_/](?:224|256)\b)?)(?:[^0-9]|$)`)
	sha3Re    = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:sha-?3[-_]?|sha3\.(?:New|Sum))(224|256|384|512)(?:[^0-9]|$)|(?:^|[^a-z0-9])shake[-_]?(128|256)(?:[^0-9]|$)`)
	blake2Re  = regexp.MustCompile(`(?i)blake2(b|s)`)
	//the hash an HMAC or PBKDF2 uses, also inside a name such as HmacSHA256 or PBKDF2WithHmacSHA512
	hashRe = regexp.MustCompile(`(?i)sha-?3[-_](224|256|384|512)|sha[-_]?(?:2[-_])?(224|256|384|512)|sha-?(1)(?:[^0-9]|$)|(md5)`)
	tlsRe  = regexp.MustCompile(`(?i)tls(?:v|_|\s)?1[._]?([23])(?:[^0-9]|$)`)
)

// inventoryNames lists what an inventory rule match names: one name per algorithm of the rule group
// ("AES/ChaCha20-Poly1305") the text shows; other names in the group are taken as they are
func inventoryNames(group, text string) []string {
	keys := strings.Split(group, "/")
	var out []string
	for _, k := range keys {
		fam, ok := inventoryFamilies[k]
		if !ok {
			out = appendNew(out, k)
			continue
		}
		names := fam.names(text)
		if len(names) == 0 && len(keys) == 1 && fam.bare != "" {
			names = []string{fam.bare}
		}
		for _, n := range names {
			out = appendNew(out, n)
		}
	}
	return out
}

func appendNew(xs []string, s string) []string {
	for _, x := range xs {
		if x == s {
			return xs
		}
	}
	return append(xs, s)
}

// matchNames is prefix plus the first group of every match; SHA-512/256 is written with a slash
func matchNames(re *regexp.Regexp, text, prefix string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out = appendNew(out, prefix+strings.NewReplacer("_", "/", "-", "/").Replace(m[1]))
	}
	return out
}

// aesNames reads key size and mode: aes-256-gcm, AES/GCM/NoPadding, EVP_aes_128_cbc, aes256gcm16; a
// mode named apart (modes.CBC, cipher.NewGCM) belongs to the one AES of the text
func aesNames(text string) []string {
	var out []string
	all := aesRe.FindAllStringSubmatch(text, -1)
	//one AES named more than once (AES.GCM.seal(..., nonce: AES.GCM.Nonce(...))) is still a single one
	single := true
	for _, m := range all {
		if !strings.EqualFold(m[1]+m[2], all[0][1]+all[0][2]) {
			single = false
		}
	}
	for _, m := range all {
		name := "AES"
		bits := m[1]
		if bits == "" && single {
			if mb := aesBitsRe.FindStringSubmatch(text); mb != nil {
				bits = mb[1]
			}
		}
		if bits != "" {
			name += "-" + bits
		}
		mode := strings.ToUpper(m[2])
		if mode == "" && single {
			if mm := aesModeRe.FindStringSubmatch(text); mm != nil {
				mode = mm[1]
			}
		}
		if mode != "" {
			name += "-" + mode
		}
		out = appendNew(out, name)
	}
	return out
}

func chachaNames(text string) []string {
	var out []string
	for _, m := range chachaRe.FindAllStringSubmatch(text, -1) {
		name := strings.ToUpper(m[1]) + "ChaCha20"
		if m[2] != "" {
			name += "-Poly1305"
		}
		out = appendNew(out, name)
	}
	return out
}

func sha3Names(text string) []string {
	var out []string
	for _, m := range sha3Re.FindAllStringSubmatch(text, -1) {
		if m[1] != "" {
			out = appendNew(out, "SHA3-"+m[1])
		} else {
			out = appendNew(out, "SHAKE"+m[2])
		}
	}
	return out
}

// withHash names an HMAC or PBKDF2 with the first hash the text shows: HMAC-SHA256, PBKDF2-SHA512
func withHash(name, text string) []string {
	m := hashRe.FindStringSubmatch(text)
	switch {
	case m == nil:
		return nil
	case m[1] != "":
		return []string{name + "-SHA3-" + m[1]}
	case m[2] != "":
		return []string{name + "-SHA" + m[2]}
	case m[3] != "":
		return []string{name + "-SHA1"}
	}
	return []string{name + "-MD5"}
}

func tlsNames(text string) []string {
	var out []string
	for _, m := range tlsRe.FindAllStringSubmatch(text, -1) {
		out = appendNew(out, "TLS 1."+m[1])
	}
	return out
}
