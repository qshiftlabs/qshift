package fix

import (
	"go/parser"
	"go/token"
	"regexp"
	"strings"

	"github.com/qshiftlabs/qshift/internal/rules"
)

const (
	goServer = "Go"
	goOld    = "go-tls-old-version"
	goCurves = "go-tls-curves-no-pq"
	goPQ     = "tls." + pqGroup
)

// FixableGo are the rules GoCode can rewrite
var FixableGo = []string{goOld, goCurves}

var (
	goMinVersion = regexp.MustCompile(`^(.*\bMinVersion\s*:?=?\s*tls\.)(?:VersionSSL30|VersionTLS10|VersionTLS11)\b(.*)$`)
	goOldMax     = regexp.MustCompile(`\bMaxVersion\s*:?=?\s*tls\.(?:VersionSSL30|VersionTLS10|VersionTLS11)\b`)
	goCurveList  = regexp.MustCompile(`^(.*\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\{)(.*)$`)
	goFirstCurve = regexp.MustCompile(`^(\s*)(tls\.\w+\s*[,}].*)$`)
	goGenerated  = regexp.MustCompile(`(?m)^// Code generated .* DO NOT EDIT\.$`)
	goBranch     = regexp.MustCompile(`^\s*(case\b.*:|default:|if\b.*\{|\}\s*else\b.*\{)\s*(//.*)?$`)
	//lines between a condition and what it guards
	goSkip     = regexp.MustCompile(`^\s*(?://.*)?$`)
	goInline   = regexp.MustCompile(`^\s*(?:if\b.*\{|case\b[^"]*:|\}\s*else\b.*\{).*\bMinVersion`)
	goBuildOld = regexp.MustCompile(`(?m)^//go:build .*!go1\.`)
)

// GoCode raises an old crypto/tls MinVersion to TLS 1.2 and puts X25519MLKEM768 first in a classic-only
// CurvePreferences list. hybrid says the module's go.mod asks for Go 1.24 or newer, the first whose
// crypto/tls has that group: with an older one the code would not compile.
func GoCode(rel string, content []byte, set *rules.Set, hybrid bool) Result {
	refuse := ""
	switch {
	case goGenerated.Match(content):
		refuse = "the file is generated: change its generator"
	case !importsCryptoTLS(rel, content):
		refuse = "tls is not the crypto/tls package here"
	}
	res := apply(rel, "go", FixableGo, content, set, func(rule string, lines []string, n int) (edit, string) {
		if refuse != "" {
			return edit{}, refuse
		}
		body := noEOL(lines[n-1])
		if rule == goOld {
			if goOldMax.Match(content) {
				return edit{}, "the file also sets a MaxVersion below TLS 1.2: raise both together"
			}
			//under if or case the old version is somebody's setting, not a default
			above := n - 2
			for above >= 0 && goSkip.MatchString(noEOL(lines[above])) {
				above--
			}
			if above >= 0 && goBranch.MatchString(noEOL(lines[above])) || goInline.MatchString(body) {
				return edit{}, "it is set only on a condition: check what asks for the old version"
			}
			if m := goMinVersion.FindStringSubmatch(body); m != nil {
				if strings.Count(m[1], `"`)%2 == 1 || strings.Count(m[1], "`")%2 == 1 {
					return edit{}, "it stands in a text, not in code"
				}
				return edit{line: n, to: m[1] + "VersionTLS12" + m[2], server: goServer}, ""
			}
			return edit{}, notRewritten
		}
		if !hybrid || goBuildOld.Match(content) {
			return edit{}, goPQ + " needs go 1.24 or newer in go.mod; or remove CurvePreferences"
		}
		m := goCurveList.FindStringSubmatch(body)
		if m == nil {
			return edit{}, notRewritten
		}
		if strings.HasPrefix(strings.TrimSpace(m[2]), "tls.") {
			return edit{line: n, to: m[1] + goPQ + ", " + strings.TrimLeft(m[2], " "), server: goServer}, ""
		}
		//the list starts on the next line; the group goes on that line too, so no line number moves
		if strings.TrimSpace(m[2]) == "" && n < len(lines) {
			if e := goFirstCurve.FindStringSubmatch(noEOL(lines[n])); e != nil {
				return edit{line: n + 1, to: e[1] + goPQ + ", " + e[2], server: goServer}, ""
			}
		}
		return edit{}, notRewritten
	})
	if len(res.Changes) == 0 {
		return res
	}
	if _, err := parser.ParseFile(token.NewFileSet(), rel, res.Content, parser.SkipObjectResolution); err != nil {
		for _, c := range res.Changes {
			res.Manual = append(res.Manual, Manual{rel, c.Line, c.RuleID, "an automatic change did not parse as Go"})
		}
		res.Content, res.Changes = content, nil
	}
	return res
}

// importsCryptoTLS reports whether the name tls is crypto/tls in this file (and not, say, a uTLS fork)
func importsCryptoTLS(rel string, content []byte) bool {
	f, err := parser.ParseFile(token.NewFileSet(), rel, content, parser.ImportsOnly)
	if err != nil {
		return false
	}
	for _, i := range f.Imports {
		if i.Path.Value == `"crypto/tls"` && (i.Name == nil || i.Name.Name == "tls") {
			return true
		}
	}
	return false
}
