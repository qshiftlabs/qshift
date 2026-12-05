package source

import (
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
)

var (
	propLine   = regexp.MustCompile(`^\s*([\w.\-]+)\s*[=:]\s*(\S+)`)
	weakCipher = regexp.MustCompile(`(?i)^(DESede|DES|TripleDES|3DES|RC4|ARCFOUR|RC2|Blowfish|PBEWith\w*(DES|RC2|RC4)\w*|PBEWithMD5\w*)\b`)
	weakHash   = regexp.MustCompile(`(?i)^(MD2|MD4|MD5|SHA1|SHA-1|SHA)$`)
	//getProperty("key"...), @Value("${key}"), env.getProperty("key")
	propRead = regexp.MustCompile(`(?:getProperty\s*\(\s*|\$\{)"?([\w.\-]+)`)
)

var jvmExts = map[string]bool{".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true}

type propValue struct {
	value, file string
	line        int
	hash        bool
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
	walk.Read(props, maxFileBytes, opts.OnSkip, func(f walk.File, content []byte) {
		for i, l := range SplitLines(Decode(content)) {
			m := propLine.FindStringSubmatch(l)
			if m == nil || strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			v := strings.TrimSpace(m[2])
			switch {
			case weakCipher.MatchString(v):
				weak[m[1]] = propValue{v, f.Rel, i + 1, false}
			case weakHash.MatchString(v):
				weak[m[1]] = propValue{v, f.Rel, i + 1, true}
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
				if !ok {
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
