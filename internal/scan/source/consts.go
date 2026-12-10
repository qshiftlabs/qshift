package source

import (
	"regexp"
	"strings"
)

// A crypto call often names its algorithm or key size through a constant set a few lines up
// (HASH_ALG = "sha1" ... hashlib.new(HASH_ALG)). Lines that use such a constant are matched a second
// time with the value put in its place.
var (
	//NAME = "sha1", private static final String NAME = "DSA";, const char *NAME = "SHA1";, NAME := 1024
	constDef = regexp.MustCompile(`^\s*(?:export\s+)?(?:(?:public|private|protected|internal|static|final|readonly|const|let|var|val|constexpr)\s+)*(?:[A-Za-z_][\w.<>\[\]]*[\s*]+)?\*?([A-Za-z_]\w*)\s*(?::\s*[\w.\[\]|]+\s*)?:?=\s*(?:(["'])([A-Za-z0-9/_.\-]{2,40})["']|(\d{3,5}))\s*;?\s*(?:(?://|#).*)?$`)
	//#define NAME "SHA1"
	constDefine = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\s+(?:(["'])([A-Za-z0-9/_.\-]{2,40})["']|(\d{3,5}))\s*$`)
	//only values that can name an algorithm or a key size are put in
	algValue = regexp.MustCompile(`(?i)md[245]|sha|des|rc[24]|rsa|dsa|ecdh|ecdsa|^ec$|^dh|diffie|ed25519|ed448|x25519|x448|aes|blowfish|chacha|ml-?kem|ml-?dsa|slh|kyber|dilithium|tls|ssl|secp|prime\d|p-?(256|384|521)|curve|hmac`)
	keySizes = map[string]bool{"192": true, "224": true, "256": true, "384": true, "512": true, "521": true, "768": true,
		"1024": true, "1536": true, "2048": true, "3072": true, "4096": true, "8192": true}
)

// constLangs are the rule languages whose files get constants put in; config, manifests and shell
// have their own variable syntax
var constLangs = map[string]bool{"python": true, "java": true, "csharp": true, "javascript": true, "go": true, "c": true,
	"php": true, "ruby": true, "rust": true, "swift": true}

// withConstants returns, for each line that uses a constant defined once in the file, the line with
// the constant's value in its place ("" for every other line); nil when the file has none
func withConstants(lang string, lines []string, comments []bool) []string {
	if !constLangs[lang] {
		return nil
	}
	type def struct {
		value string
		line  int
		count int
	}
	defs := map[string]*def{}
	for i, line := range lines {
		if comments[i] || (!strings.Contains(line, "=") && !strings.Contains(line, "define")) {
			continue
		}
		m := constDef.FindStringSubmatch(line)
		if m == nil {
			m = constDefine.FindStringSubmatch(line)
		}
		if m == nil {
			continue
		}
		value := m[4]
		if m[3] != "" {
			value = m[2] + m[3] + m[2]
		}
		if (m[3] != "" && !algValue.MatchString(m[3])) || (m[4] != "" && !keySizes[m[4]]) {
			continue
		}
		if d, ok := defs[m[1]]; ok {
			d.count++
			continue
		}
		defs[m[1]] = &def{value: value, line: i, count: 1}
	}
	var names []string
	for n, d := range defs {
		if d.count == 1 {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	use := regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\b`)
	out := make([]string, len(lines))
	found := false
	for i, line := range lines {
		if comments[i] || !use.MatchString(line) {
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range use.FindAllStringIndex(line, -1) {
			n := line[m[0]:m[1]]
			//the name being set here (a keyword argument, an assignment) is not a use of the constant
			rest := strings.TrimLeft(line[m[1]:], " \t")
			if defs[n].line == i || (strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==")) {
				continue
			}
			b.WriteString(line[last:m[0]])
			b.WriteString(defs[n].value)
			last = m[1]
		}
		b.WriteString(line[last:])
		if s := b.String(); s != line {
			out[i] = s
			found = true
		}
	}
	if !found {
		return nil
	}
	return out
}
