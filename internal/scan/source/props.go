package source

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

// Rule IDs of Java code that reads a weak algorithm from a .properties file.
const (
	ConfigCipherRule = "java-config-weak-cipher"
	ConfigHashRule   = "java-config-weak-hash"
	ConfigKeyRule    = "java-config-classic-key"
)

var (
	propLine   = regexp.MustCompile(`^\s*([\w.\-]+)\s*[=:]\s*(\S+)`)
	weakCipher = regexp.MustCompile(`(?i)^(DESede|DES|TripleDES|3DES|RC4|ARCFOUR|RC2|Blowfish|PBEWith\w*(DES|RC2|RC4)\w*|PBEWithMD5\w*)\b`)
	weakHash   = regexp.MustCompile(`(?i)^(MD2|MD4|MD5|SHA1|SHA-1|SHA)$`)
	//a public key algorithm, only under a key that names an algorithm (country=EC is not one)
	classicKey = regexp.MustCompile(`^(RSA|EC|ECDSA|ECDH|DSA|DH|DiffieHellman|EdDSA|Ed25519|Ed448|XDH|X25519|X448)$`)
	algKey     = regexp.MustCompile(`(?i)(alg|algorithm|keytype|key-type|key_type)$`)
	//and only where the code makes or reads a key with it
	keyAPI   = regexp.MustCompile(`\b(KeyPairGenerator|KeyFactory|KeyAgreement|Signature)\.getInstance\s*\(`)
	sizeProp = regexp.MustCompile(`^\d{3,5}$`)
	//getProperty("key"...), @Value("${key}"), env.getProperty("key")
	propRead = regexp.MustCompile(`(?:getProperty\s*\(\s*|\$\{)"?([\w.\-]+)`)
)

var jvmExts = map[string]bool{".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true}

type propValue struct {
	value, file string
	line        int
	hash, key   bool
}

// ConfigAlgorithms finds Java and Kotlin code that reads a weak cipher or hash name from a .properties
// file of the project (Properties.getProperty, Spring @Value): the code line gets the finding, naming
// the file and key the value comes from. The .properties line itself is reported by the conf rules.
func ConfigAlgorithms(list []walk.File, opts Options) []model.Finding {
	var props, code []walk.File
	for _, f := range list {
		ext := strings.ToLower(path.Ext(f.Rel))
		if ext == ".properties" {
			props = append(props, f)
		} else if jvmExts[ext] && (opts.NoDefaultIgnores || opts.Tests || !IsTestFile(f.Entry.Name())) {
			code = append(code, f)
		}
	}
	if len(props) == 0 || len(code) == 0 {
		return nil
	}
	weak := map[string]propValue{}
	sizes := map[string]int{}
	walk.Read(props, maxFileBytes, opts.OnSkip, func(f walk.File, content []byte) {
		for i, l := range SplitLines(Decode(content)) {
			m := propLine.FindStringSubmatch(l)
			if m == nil || strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			v := strings.TrimSpace(m[2])
			switch {
			case weakCipher.MatchString(v):
				weak[m[1]] = propValue{v, f.Rel, i + 1, false, false}
			case weakHash.MatchString(v):
				weak[m[1]] = propValue{v, f.Rel, i + 1, true, false}
			case classicKey.MatchString(v) && algKey.MatchString(m[1]):
				weak[m[1]] = propValue{v, f.Rel, i + 1, false, true}
			case sizeProp.MatchString(v):
				sizes[m[1]], _ = strconv.Atoi(v)
			}
		}
	})
	if len(weak) == 0 {
		return nil
	}
	var out []model.Finding
	walk.Read(code, maxFileBytes, opts.OnSkip, func(f walk.File, content []byte) {
		lines := SplitLines(Decode(content))
		var comments []bool
		for i, l := range lines {
			for _, m := range propRead.FindAllStringSubmatch(l, -1) {
				p, ok := weak[m[1]]
				if !ok || (p.key && !keyAPI.MatchString(l)) {
					continue
				}
				fd := model.Finding{
					RuleID:     ConfigCipherRule,
					Kind:       model.KindSource,
					Location:   model.Location{Path: f.Rel, Line: i + 1},
					Algorithm:  p.value,
					Primitive:  "cipher",
					Level:      model.LevelHigh,
					Confidence: "medium",
					Description: "Reads the algorithm " + p.value + " from " + p.file + " (" + m[1] + ", line " + strconv.Itoa(p.line) +
						"): weak today",
					CNSA2:   "Weak today. CNSA 2.0 symmetric encryption: AES-256.",
					Fix:     "Set " + m[1] + " in " + p.file + " to AES/GCM/NoPadding with a 256-bit key.",
					Snippet: Snippet(l),
				}
				if p.hash {
					fd.RuleID, fd.Primitive = ConfigHashRule, "hash"
					fd.CNSA2 = "Broken or weak hash, not allowed. CNSA 2.0 hashes: SHA-384 or SHA-512."
					fd.Fix = "Set " + m[1] + " in " + p.file + " to SHA-384 or SHA-512."
				}
				if p.key {
					fd.RuleID, fd.Primitive, fd.Level = ConfigKeyRule, "signature-or-kem", model.LevelCritical
					fd.Description = "Reads the key algorithm " + p.value + " from " + p.file + " (" + m[1] + ", line " + strconv.Itoa(p.line) +
						"): quantum-vulnerable"
					fd.CNSA2 = "Quantum-vulnerable. CNSA 2.0 replacements: ML-DSA-87 (signatures), ML-KEM-1024 (key establishment)."
					fd.Fix = "Plan the move of " + m[1] + " in " + p.file + " to ML-DSA-87 or ML-KEM-1024 once the code and its peers support them."
					fd.KeySize = configKeySize(lines, i, sizes)
					if model.WeakKeySize(fd.Algorithm, fd.KeySize) {
						fd.Level = model.LevelHigh
						fd.Description += fmt.Sprintf(" (%d bits: weak today)", fd.KeySize)
					}
				}
				if comments == nil {
					comments = commentLines("java", lines)
				}
				if comments[i] {
					continue
				}
				if reason, ok := suppression(lines, comments, i, fd.RuleID); ok {
					fd.Suppressed, fd.SuppressReason = true, reason
				}
				out = append(out, fd)
			}
		}
	})
	return out
}

// configKeySize is the size a getProperty on the key line or the next lines reads from the .properties
// files (kpg.initialize(Integer.parseInt(props.getProperty("keypair.size")))), 0 when none
func configKeySize(lines []string, i int, sizes map[string]int) int {
	for j := i; j < len(lines) && j <= i+keySizeLookdown; j++ {
		for _, m := range propRead.FindAllStringSubmatch(lines[j], -1) {
			if n, ok := sizes[m[1]]; ok {
				return n
			}
		}
	}
	return 0
}
