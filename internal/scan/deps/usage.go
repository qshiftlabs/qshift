package deps

import (
	"path"
	"regexp"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

// Usage values of a dependency finding.
const (
	UsageImported    = "imported"
	UsageNotImported = "not-imported"
)

// source file extensions per ecosystem, and the import line that names a package (%s = the names)
var usageLangs = map[string]struct {
	exts    []string
	pattern string
}{
	"pypi":     {[]string{".py", ".pyx", ".ipynb"}, `(?m)(?:import_module|__import__)\(\s*["'](?:%s)\b|^[ \t"]*(?:from[ \t]+|import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*)(?:%s)\b`},
	"npm":      {[]string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte"}, `(?:require\(\s*|from\s+|import\s*\(?\s*)['"](?:%s)['"/]`},
	"maven":    {[]string{".java", ".kt", ".kts", ".scala", ".groovy"}, `(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?(?:%s)\.|(?:^|[^\w.])(?:%s)(?:\.[a-z]\w*)*\.[A-Z]`},
	"nuget":    {[]string{".cs", ".vb", ".fs", ".razor", ".cshtml"}, `(?m)^[ \t]*@?(?:global[ \t]+)?(?:using|Imports|open)[ \t]+(?:static[ \t]+)?(?:\w+[ \t]*=[ \t]*)?(?:%s)\b|(?:^[ \t]*(?:(?:public|private|protected|internal|static|readonly)[ \t]+)*|new[ \t]+|[=(:<,.!][ \t]*)(?:global::)?(?:%s)\.[A-Z]`},
	"golang":   {[]string{".go"}, `"(?:%s)(?:/[^"]*)?"`},
	"cargo":    {[]string{".rs"}, `\b(?:%s)(?:::|\s+as\s+\w+\s*;)|\bextern\s+crate\s+(?:%s)\b`},
	"composer": {[]string{".php"}, `(?:^|[\s\\(])(?:%s)\\`},
	"conan":    {cExts, `(?m)^[ \t]*#[ \t]*include[ \t]*[<"](?:%s)[/.]`},
	"vcpkg":    {cExts, `(?m)^[ \t]*#[ \t]*include[ \t]*[<"](?:%s)[/.]`},
	//Erlang calls a module (jose_jwk:sign), Elixir aliases or calls one (JOSE.JWK, Joken.Signer)
	"hex": {[]string{".erl", ".hrl", ".ex", ".exs"}, `(?:^|[^\w.:])(?:%s)`},
	"pub": {[]string{".dart"}, `(?:%s)`},
	//require "resty.openssl.pkey", require("resty.jwt")
	"luarocks": {[]string{".lua"}, `(?:^|[^\w.:])require[ \t(]*['"](?:%s)['".]`},
	//require "jwt", require "json/jwt"
	"rubygems":  {[]string{".rb"}, `(?m)^[ \t]*require[ \t(]*['"](?:%s)['"/]`},
	"swift":     {[]string{".swift"}, `(?m)^[ \t]*(?:@testable[ \t]+|@_implementationOnly[ \t]+)?import[ \t]+(?:%s)\b`},
	"cocoapods": {[]string{".swift"}, `(?m)^[ \t]*(?:@testable[ \t]+|@_implementationOnly[ \t]+)?import[ \t]+(?:%s)\b`},
}

var cExts = []string{".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm"}

// importNames are the names code uses to import a package: the library's imports field, else the
// package name itself (Rust crates with _ for -)
func importNames(lib *Library, eco, pkg string) []string {
	if len(lib.Imports) > 0 {
		return lib.Imports
	}
	if eco == "cargo" {
		pkg = strings.ReplaceAll(pkg, "-", "_")
	}
	return []string{pkg}
}

// MarkUsage says for each dependency finding whether source code imports the library. A library that
// lacks post-quantum support (medium or info) or that has it (ok) and that nothing imports came in with
// another package: it drops to info and does not count for the grade, so a lock file alone never makes
// a project look ready. Weak-today and end-of-support findings keep their level. Nothing is marked for
// an ecosystem without any source file to look at.
func MarkUsage(fs []model.Finding, list []walk.File, onSkip func(string, error)) {
	libs, err := Libraries()
	if err != nil {
		return
	}
	byID := map[string]*Library{}
	for _, l := range libs {
		byID[l.ID] = l
	}
	type want struct {
		lib      *Library
		eco, pkg string
	}
	var idx []int
	wants := map[string]want{}
	for i, f := range fs {
		if f.Package == nil || f.Kind != model.KindDependency {
			continue
		}
		lib := byID[strings.TrimSuffix(f.RuleID, "-ok")]
		if lib == nil {
			continue
		}
		if _, ok := usageLangs[f.Package.Ecosystem]; !ok {
			continue
		}
		idx = append(idx, i)
		wants[usageKey(f)] = want{lib, f.Package.Ecosystem, f.Package.Name}
	}
	if len(idx) == 0 {
		return
	}
	//one pattern per library and ecosystem; files read once
	type matcher struct {
		re   *regexp.Regexp
		exts []string
		hit  string
	}
	matchers := map[string]*matcher{}
	extWanted := map[string]bool{}
	for k, w := range wants {
		var q []string
		for _, n := range importNames(w.lib, w.eco, w.pkg) {
			q = append(q, regexpQuote(n))
		}
		lang := usageLangs[w.eco]
		re := compileUsage(w.eco, q)
		if re == nil {
			continue
		}
		//Bouncy Castle is often used by the name of its provider only: Cipher.getInstance("AES", "BC")
		if strings.HasPrefix(w.lib.ID, "dep-maven-bouncycastle") {
			re = regexp.MustCompile(re.String() + `|["'](?:BC|BCFIPS|BCJSSE)["']`)
		}
		matchers[k] = &matcher{re: re, exts: lang.exts}
		for _, e := range lang.exts {
			extWanted[e] = true
		}
	}
	var files []walk.File
	present := map[string]bool{}
	for _, f := range list {
		ext := strings.ToLower(path.Ext(f.Rel))
		if extWanted[ext] {
			files = append(files, f)
			present[ext] = true
		}
	}
	walk.Read(files, maxFileBytes, onSkip, func(f walk.File, content []byte) {
		ext := strings.ToLower(path.Ext(f.Rel))
		for _, m := range matchers {
			if m.hit != "" || !contains(m.exts, ext) {
				continue
			}
			if m.re.Match(content) {
				m.hit = f.Rel
			}
		}
	})
	for _, i := range idx {
		f := &fs[i]
		m := matchers[usageKey(*f)]
		if m == nil {
			continue
		}
		any := false
		for _, e := range m.exts {
			any = any || present[e]
		}
		if !any {
			continue
		}
		if m.hit != "" {
			f.Usage = UsageImported
			addSentence(f, "The code imports it ("+m.hit+").")
			continue
		}
		f.Usage = UsageNotImported
		origin := ": it comes in with another package"
		if f.Package.Via != "" || !isLockFile(f.Location.Path) {
			//evaluate already named it, or the project's own manifest asks for it
			origin = ""
		}
		if f.Level.Rank() > model.LevelMedium.Rank() {
			addSentence(f, "Nothing in the code imports it directly"+origin+".")
			continue
		}
		addSentence(f, "Nothing in the code imports it directly"+origin+", so it does not count for the grade.")
		f.Level = model.LevelInfo
	}
}

// isLockFile reports a file that also lists what comes in with other packages
func isLockFile(rel string) bool {
	n := strings.ToLower(path.Base(rel))
	return strings.Contains(n, "lock") || n == "npm-shrinkwrap.json" || n == "package.resolved" || n == "packages.config"
}

var regexpQuote = regexp.QuoteMeta

func usageKey(f model.Finding) string {
	return f.RuleID + "\x00" + f.Package.Ecosystem + "\x00" + f.Package.Name
}

// compileUsage builds the import pattern of an ecosystem for quoted names; nil when it does not compile
func compileUsage(eco string, quoted []string) *regexp.Regexp {
	re, err := regexp.Compile(strings.Replace(usageLangs[eco].pattern, "%s", strings.Join(quoted, "|"), -1))
	if err != nil {
		return nil
	}
	return re
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
