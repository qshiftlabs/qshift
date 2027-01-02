package deps

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"slices"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

// Go before 1.24 has no crypto/mlkem, and a main module whose go line is older keeps the
// GODEBUG default tlsmlkem=0, so its programs offer no hybrid key exchange even when built with a newer Go
const goFirstHybridTLS = "1.24"

// GoDirectiveRule is the finding id for a go.mod go line older than 1.24.
const GoDirectiveRule = "go-mod-pq-tls-off"

// GodebugRule is the source rule reused for GODEBUG settings in go.mod.
const GodebugRule = "go-godebug-pq-off"

// GoTLSDefaultRule is the finding id for a go.mod whose programs get crypto/tls's hybrid default; MarkGoTLSDefault
// keeps it only when the module's code uses TLS.
const GoTLSDefaultRule = "go-tls-hybrid-default"

// GodebugWeakRule is the source rule for GODEBUG settings that let weak crypto back in.
const GodebugWeakRule = "go-godebug-weak"

var (
	goLine = regexp.MustCompile(`^go\s+(\d+(?:\.\d+)*)`)
	//replace github.com/a/b v1.2.0 => github.com/c/d v1.3.0
	goReplace      = regexp.MustCompile(`^(?:replace\s+)?(\S+)(?:\s+(v\S+))?\s+=>\s+(\S+)(?:\s+(v\S+))?`)
	goRequire      = regexp.MustCompile(`^(?:require\s+)?([A-Za-z0-9._~/-]+\.[A-Za-z0-9._~/-]+)\s+(v[0-9][^\s]*)`)
	goDebugDefault = regexp.MustCompile(`\bdefault=go(\d+(?:\.\d+)*)\b`)
	//only tlsmlkem decides X25519MLKEM768; tlssecpmlkem is the SecP256r1 group
	goMlkemOn  = regexp.MustCompile(`(?:^|\W)tlsmlkem=1\b`)
	goMlkemOff = regexp.MustCompile(`(?:^|\W)tlsmlkem=0\b`)
	//fallback when no rule set is given; the same pattern as the go-godebug-pq-off rule
	goGodebugPQ = regexp.MustCompile("\\btls(secp)?mlkem=0\\s*($|[\"'`,])")
	//fallback, the same pattern as the go-godebug-weak rule
	goGodebugWeak = regexp.MustCompile("\\b(rsa1024min=0|x509sha1=1|tlsrsakex=1|tls3des=1|tls10server=1)\\s*($|[\"'`,])")
)

// godebugRules returns the GODEBUG rules a setting line matches, with the source rules when there are some
func (f *file) godebugRules(line string) []string {
	var ids []string
	for _, g := range []struct {
		id       string
		fallback *regexp.Regexp
	}{{GodebugRule, goGodebugPQ}, {GodebugWeakRule, goGodebugWeak}} {
		hit := g.fallback.MatchString(line)
		if f.set != nil {
			if r := f.set.Get(g.id); r != nil {
				hit = r.MatchLine(line) >= 0
			}
		}
		if hit {
			ids = append(ids, g.id)
		}
	}
	return ids
}

// classicKex is a dependency config finding about TLS key exchange that stays classic
func classicKex(rule string, level model.Level, confidence string) model.Finding {
	return model.Finding{RuleID: rule, Kind: model.KindConfig, Algorithm: "classic ECDHE groups only", Primitive: "key-agreement", Level: level, Confidence: confidence}
}

// oldGoDefault reports a go line or godebug default older than Go 1.24, which keeps tlsmlkem=0
func (f *file) oldGoDefault(v, what string, line int) {
	if compareVersions(v, goFirstHybridTLS) >= 0 {
		return
	}
	fd := classicKex(GoDirectiveRule, model.LevelMedium, "medium")
	fd.Description, fd.CNSA2, fd.Fix = what+" in go.mod keeps the hybrid ML-KEM key exchange of crypto/tls off for programs built from this module (GODEBUG default tlsmlkem=0)",
		"Hybrid key exchange is the step towards ML-KEM-1024. A library module's go line does not change the programs that import it.",
		"Raise the go line and any godebug default to 1.24 or later (go mod edit -go=1.24), or add godebug tlsmlkem=1 to go.mod."
	f.finding(fd, line)
}

// goTLSDefault notes that crypto/tls offers X25519MLKEM768 by default for this module; what is the go.mod setting that decides it
func (f *file) goTLSDefault(what string, line int) {
	f.finding(model.Finding{
		RuleID: GoTLSDefaultRule, Kind: model.KindConfig, Algorithm: "X25519MLKEM768", Primitive: "key-agreement",
		Level: model.LevelInfo, Confidence: "medium", Via: "Go crypto/tls default (" + what + " in go.mod)",
		Description: "crypto/tls offers and prefers the hybrid X25519MLKEM768 key exchange by default for programs built from this module (" + what +
			" in go.mod); a tls.Config with its own CurvePreferences replaces it, and such lists are reported on their own. Not graded: the code does not choose it, and the other side must support it too.",
		CNSA2: "Post-quantum hybrid, below CNSA 2.0, which asks for ML-KEM-1024.",
		Fix:   "None needed for the NIST or EU profile. For National Security Systems set CurvePreferences with tls.SecP384r1MLKEM1024 first (Go 1.26+).",
	}, line)
}

// parseGodebugEnv reads GODEBUG settings in Dockerfiles, .env files and Kubernetes or Compose YAML
func parseGodebugEnv(f *file, _ []byte) {
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "#") || !strings.Contains(t, "=0") && !strings.Contains(t, "=1") {
			continue
		}
		ids := f.godebugRules(t)
		if len(ids) == 0 {
			continue
		}
		//the setting is on the GODEBUG line, or on the value line under name: GODEBUG in YAML
		near := strings.Contains(t, "GODEBUG")
		for j := i - 1; j >= 0 && j >= i-2 && !near; j-- {
			near = strings.Contains(f.lines[j], "GODEBUG")
		}
		for _, id := range ids {
			if near {
				f.godebug(id, i+1)
			}
		}
	}
}

// HybridTLS reports whether the go line of a go.mod asks for a Go whose crypto/tls has X25519MLKEM768
func HybridTLS(gomod []byte) bool {
	for _, l := range splitLines(gomod) {
		if m := goLine.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			return compareVersions(m[1], goFirstHybridTLS) >= 0
		}
	}
	return false
}

func parseGoMod(f *file, _ []byte) {
	block := ""
	var goVer, debugVer string
	goAt, debugAt := 0, 0
	mlkemOn, mlkemOff := false, false
	defer func() {
		if goVer == "" {
			return
		}
		if mlkemOn {
			//tlsmlkem=1 turns the hybrid on whatever the go line says
			kept := f.extra[:0]
			for _, x := range f.extra {
				if x.RuleID != GoDirectiveRule {
					kept = append(kept, x)
				}
			}
			f.extra = kept
		}
		what, ver, at := "go "+goVer, goVer, goAt
		if debugVer != "" {
			what, ver, at = "godebug default=go"+debugVer, debugVer, debugAt
		}
		switch {
		case mlkemOff:
		case compareVersions(ver, goFirstHybridTLS) >= 0:
			f.goTLSDefault(what, at)
		case mlkemOn:
			f.goTLSDefault("godebug tlsmlkem=1", at)
		}
	}()
	//the build takes what stands on the right side; a folder there has no version, and a fork
	//under another name is still named by what it is a fork of
	var replaced [][]string
	defer func() {
		//one for a single version goes before one for all
		slices.SortStableFunc(replaced, func(a, b []string) int { return strings.Compare(b[1], a[1]) })
		done := map[int]bool{}
		for _, r := range replaced {
			for i := range f.deps {
				if done[i] {
					continue
				}
				if d := &f.deps[i]; d.name == r[0] && r[2] == r[0] && (r[1] == "" || r[1] == d.version) && r[3] != "" {
					d.version, done[i] = r[3], true
				}
			}
		}
	}()
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if j := strings.Index(t, "//"); j >= 0 {
			t = strings.TrimSpace(t[:j])
		}
		if t == "" {
			continue
		}
		if t == ")" {
			block = ""
			continue
		}
		if strings.HasSuffix(t, "(") {
			block = strings.TrimSpace(strings.TrimSuffix(t, "("))
			continue
		}
		switch {
		case block == "" && goLine.MatchString(t):
			v := goLine.FindStringSubmatch(t)[1]
			goVer, goAt = v, i+1
			f.oldGoDefault(v, "go "+v, i+1)
		case block == "godebug" || strings.HasPrefix(t, "godebug "):
			if m := goDebugDefault.FindStringSubmatch(t); m != nil {
				debugVer, debugAt = m[1], i+1
				f.oldGoDefault(m[1], "godebug default=go"+m[1], i+1)
			}
			if goMlkemOn.MatchString(t) {
				mlkemOn = true
			}
			if goMlkemOff.MatchString(t) {
				mlkemOff = true
			}
			for _, id := range f.godebugRules(t) {
				f.godebug(id, i+1)
			}
		case block == "replace" || strings.HasPrefix(t, "replace "):
			if m := goReplace.FindStringSubmatch(t); m != nil {
				replaced = append(replaced, m[1:])
			}
		case block == "require" || strings.HasPrefix(t, "require "):
			if m := goRequire.FindStringSubmatch(t); m != nil {
				f.add("golang", m[1], m[2], true, false, i+1)
			}
		}
	}
}

// godebug reports a GODEBUG setting in go.mod or an env file with the same rule as in source files
func (f *file) godebug(id string, line int) {
	fd := classicKex(GodebugRule, model.LevelCritical, "high")
	fd.Description = "GODEBUG setting that switches off hybrid ML-KEM in crypto/tls"
	fd.CNSA2 = "Disables the post-quantum hybrid key exchange. CNSA 2.0 key establishment: ML-KEM-1024."
	fd.Fix = "Remove tlsmlkem=0 / tlssecpmlkem=0 (//go:debug, go.mod godebug, GODEBUG env) once peers are fixed."
	if id == GodebugWeakRule {
		fd = model.Finding{RuleID: id, Kind: model.KindConfig, Algorithm: "weak legacy crypto (GODEBUG)", Primitive: "protocol", Level: model.LevelHigh, Confidence: "high"}
		fd.Description = "GODEBUG setting that lets weak crypto back into crypto/tls or crypto/x509"
		fd.CNSA2 = "Weak today: Go turned these off by default because they can be broken or forged now."
		fd.Fix = "Remove the setting and fix the peer that needed it."
	}
	if f.set != nil {
		if r := f.set.Get(id); r != nil {
			fd.Algorithm, fd.Primitive, fd.Level = r.Finding.Algorithm, r.Finding.Primitive, r.Level()
			fd.Confidence, fd.Description, fd.CNSA2, fd.Fix = r.Finding.Confidence, r.Description, r.Finding.CNSA2, r.Finding.Fix
		}
	}
	f.finding(fd, line)
}

var msbuildRef = regexp.MustCompile(`\$\([\w.-]+\)`)

var (
	msbuildGroup     = regexp.MustCompile(`(?s)<PropertyGroup(\s[^>]*\bCondition\s*=[^>]*)>.*?</PropertyGroup>`)
	msbuildCondition = regexp.MustCompile(`\bCondition\s*=`)
	msbuildDefault   = regexp.MustCompile(`\$\(([\w.-]+)\)(?:'|&apos;)?\s*==\s*(?:''|&apos;&apos;)`)
	msbuildProperty  = regexp.MustCompile(`<([\w.-]+)(\s[^<>]*)?>\s*([^<>\s]+)\s*</([\w.-]+)>`)
)

// msbuildProperties are the values a project or props file sets. Read from the top as MSBuild does: one without a
// condition replaces those before it, one under a condition may count, so the lowest of what is left is taken.
// A default (Condition="'$(X)' == ”") counts only when nothing is set before it.
func msbuildProperties(content []byte) map[string]string {
	text := xmlComment.ReplaceAllString(string(content), "")
	groups := msbuildGroup.FindAllStringSubmatchIndex(text, -1)
	out, sure := map[string]string{}, map[string]bool{}
	for _, at := range msbuildProperty.FindAllStringSubmatchIndex(text, -1) {
		name, attrs, value := text[at[2]:at[3]], "", text[at[6]:at[7]]
		if name != text[at[8]:at[9]] {
			continue
		}
		if at[4] >= 0 {
			attrs = text[at[4]:at[5]]
		}
		condition := msbuildCondition.MatchString(attrs)
		for _, g := range groups {
			if at[0] > g[0] && at[0] < g[1] {
				condition, attrs = true, attrs+text[g[2]:g[3]]
			}
		}
		old := out[name]
		own := false
		if m := msbuildDefault.FindStringSubmatch(attrs); m != nil {
			own = strings.EqualFold(m[1], name)
		}
		switch {
		case !condition:
			out[name], sure[name] = value, true
		case own && sure[name]:
		case old == "" || versionParts(old) == nil && !sure[name]:
			out[name] = value
		//$(Other) under a condition says nothing about the version
		case versionParts(value) != nil && versionParts(old) != nil && compareVersions(value, old) < 0:
			out[name] = value
		}
		//after its default a property is set for sure
		sure[name] = sure[name] || own
	}
	return out
}

// parseMSBuild reads PackageReference / PackageVersion items of project and props files
func parseMSBuild(f *file, content []byte) {
	dec := newXML(content)
	var cur struct {
		name, version string
		line          int
		open          bool
	}
	var inVersion bool
	//an MSBuild property such as $(BcVersion): set in this file or in the props files above it
	var props map[string]string
	resolve := func(v string) string {
		if props == nil {
			props = map[string]string{}
			for _, b := range append([][]byte{content}, f.above("Directory.Packages.props", "Directory.Build.props", "eng/Versions.props", "Versions.props")...) {
				for k, x := range msbuildProperties(b) {
					if k = strings.ToLower(k); props[k] == "" {
						props[k] = x
					}
				}
			}
		}
		for n := 0; n < 5 && strings.Contains(v, "$("); n++ {
			v = msbuildRef.ReplaceAllStringFunc(v, func(m string) string {
				if x := props[strings.ToLower(m[2:len(m)-1])]; x != "" {
					return x
				}
				return m
			})
		}
		if strings.Contains(v, "$(") {
			return ""
		}
		return v
	}
	flush := func() {
		if cur.open && cur.name != "" {
			v, ref := cur.version, ""
			if strings.Contains(v, "$(") {
				v, ref = resolve(v), v
			}
			f.addRef("nuget", cur.name, v, ref, cur.line)
		}
		cur.open = false
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			f.endXML(err)
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "PackageReference", "PackageVersion", "GlobalPackageReference":
				flush()
				cur.open, cur.line, cur.name, cur.version = true, xmlLine(f, content, dec), "", ""
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "Include", "Update":
						if cur.name == "" {
							cur.name = a.Value
						}
					case "Version", "VersionOverride":
						cur.version = a.Value
					}
				}
			case "Version", "VersionOverride":
				inVersion = cur.open
			}
		case xml.CharData:
			if inVersion {
				cur.version += strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "Version", "VersionOverride":
				inVersion = false
			case "PackageReference", "PackageVersion", "GlobalPackageReference":
				flush()
			}
		}
	}
	flush()
}

func parsePackagesConfig(f *file, content []byte) {
	dec := newXML(content)
	for {
		tok, err := dec.Token()
		if err != nil {
			f.endXML(err)
			break
		}
		if t, ok := tok.(xml.StartElement); ok && t.Name.Local == "package" {
			var id, version string
			for _, a := range t.Attr {
				switch a.Name.Local {
				case "id":
					id = a.Value
				case "version":
					version = a.Value
				}
			}
			f.add("nuget", id, version, version != "", true, xmlLine(f, content, dec))
		}
	}
}

// RustlsRule is the finding id for rustls 0.23 built with only the ring provider, which has no ML-KEM.
const RustlsRule = "dep-cargo-rustls-ring-only"

func parseCargoToml(f *file, content []byte) {
	type tableDep struct {
		name, version, pkg string
		noDefault          bool
		features           string
		line               int
	}
	tables := map[string]*tableDep{}
	var order []string
	isDeps := func(t string) bool {
		return t == "dependencies" || t == "dev-dependencies" || t == "build-dependencies" || t == "workspace.dependencies" ||
			strings.HasSuffix(t, ".dependencies") || strings.HasSuffix(t, ".dev-dependencies") || strings.HasSuffix(t, ".build-dependencies")
	}
	var list []tableDep
	for _, e := range parseTOML(content) {
		//rustls.version = "0.21" under [dependencies] is a line of [dependencies.rustls]
		if k, field, ok := strings.Cut(e.key, "."); ok && isDeps(e.table) {
			if tables[e.table+"."+k] == nil {
				e.tableLine = e.line
			}
			e.table, e.key = e.table+"."+k, field
		}
		if isDeps(e.table) {
			d := tableDep{name: e.key, line: e.line}
			if v, ok := e.str(); ok {
				d.version = v
			} else {
				d.version, _ = e.inlineField("version")
				d.pkg, _ = e.inlineField("package")
				nd, _ := e.inlineField("default-features")
				d.noDefault = nd == "false"
				d.features, _ = e.inlineField("features")
			}
			list = append(list, d)
			continue
		}
		//[dependencies.rustls] tables
		dot := strings.LastIndex(e.table, ".")
		if dot < 0 || !isDeps(e.table[:dot]) {
			continue
		}
		d := tables[e.table]
		if d == nil {
			d = &tableDep{name: unquoteKey(e.table[dot+1:]), line: e.tableLine}
			tables[e.table] = d
			order = append(order, e.table)
		}
		v, _ := e.str()
		switch e.key {
		case "version":
			d.version = v
		case "package":
			d.pkg = v
		case "default-features":
			d.noDefault = e.value == "false"
		case "features":
			d.features = e.value
		}
	}
	for _, t := range order {
		list = append(list, *tables[t])
	}
	for _, d := range list {
		name := d.name
		if d.pkg != "" {
			name = d.pkg
		}
		//Cargo reads "1.2.3" as ^1.2.3, so a bare version is a range
		f.add("cargo", name, d.version, strings.HasPrefix(d.version, "="), false, d.line)
		if name == "rustls" && rustlsRingOnly(d.version, d.noDefault, d.features) {
			fd := classicKex(RustlsRule, model.LevelMedium, "medium")
			fd.Description = "rustls with only the ring crypto provider has no post-quantum key exchange"
			fd.CNSA2 = "Hybrid key exchange is the step towards ML-KEM-1024 in TLS."
			fd.Fix = `Use the aws-lc-rs provider: add "aws_lc_rs" (and "prefer-post-quantum" before 0.23.27) to the rustls features, or keep the default features.`
			f.finding(fd, d.line)
		}
	}
}

// rustlsRingOnly: the app picked the ring provider (rustls 0.23 and older), not aws-lc-rs.
// Without default features and without a provider the choice is left to the app, so that is not reported;
// rustls 0.24 moved the providers into their own crates.
func rustlsRingOnly(version string, noDefault bool, features string) bool {
	low, ok := lowerBound(version)
	if !ok || compareVersions(low, "0.24") >= 0 {
		return false
	}
	has := func(f string) bool {
		return strings.Contains(features, `"`+f+`"`) || strings.Contains(features, `'`+f+`'`)
	}
	if has("aws_lc_rs") || has("aws-lc-rs") || has("fips") {
		return false
	}
	return noDefault && has("ring")
}

func parseComposerJSON(f *file, content []byte) {
	var c map[string]json.RawMessage
	if !f.readJSON(content, &c) {
		return
	}
	for _, sec := range []string{"require", "require-dev"} {
		var deps map[string]string
		if json.Unmarshal(c[sec], &deps) != nil {
			continue
		}
		from := f.keyOffset(content, sec, 0)
		for name, spec := range deps {
			if !strings.Contains(name, "/") {
				continue
			}
			f.add("composer", name, spec, isPlainVersion(spec), false, f.lineAt(content, f.keyOffset(content, name, from)))
		}
	}
}

func parseComposerLock(f *file, content []byte) {
	var lock struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if !f.readJSON(content, &lock) {
		return
	}
	for _, p := range append(lock.Packages, lock.PackagesDev...) {
		v := strings.TrimPrefix(p.Version, "v")
		off := bytes.Index(content, []byte(`"name": "`+p.Name+`"`))
		f.add("composer", p.Name, v, isPlainVersion(v), true, f.lineAt(content, off))
	}
}

// conanRef is "name/version" with optional @user/channel and #revision; the version may be a [range]
var conanRef = regexp.MustCompile(`["']?([a-z0-9_][a-z0-9_.+-]*)/(\[[^\]]+\]|[0-9][^@#"'\s]*)`)

func addConan(f *file, ref string, line int) {
	m := conanRef.FindStringSubmatch(ref)
	if m == nil {
		return
	}
	v := m[2]
	exact := !strings.HasPrefix(v, "[")
	v = strings.Trim(v, "[]")
	f.add("conan", m[1], v, exact, false, line)
}

// conanLocked is "openssl/3.0.8#rev%time" in the lists of conan.lock, or "ref": "openssl/1.1.1k" in version 1
var conanLocked = regexp.MustCompile(`"([a-z0-9_][a-z0-9_.+-]*)/([^"/@#%\s]+)(?:[@#%][^"]*)?"`)

func parseConanLock(f *file, content []byte) {
	var lock struct {
		Requires []string `json:"requires"`
		Build    []string `json:"build_requires"`
		Graph    struct {
			Nodes map[string]struct {
				Ref string `json:"ref"`
			} `json:"nodes"`
		} `json:"graph_lock"`
	}
	if !f.readJSON(content, &lock) {
		return
	}
	//what stands under overrides was replaced
	used := map[string]bool{}
	for _, r := range append(lock.Requires, lock.Build...) {
		used[r] = true
	}
	for _, n := range lock.Graph.Nodes {
		used[n.Ref] = true
	}
	for i, l := range f.lines {
		for _, m := range conanLocked.FindAllStringSubmatch(l, -1) {
			if ref := strings.Trim(m[0], `"`); used[ref] {
				used[ref] = false
				f.add("conan", m[1], m[2], true, true, i+1)
			}
		}
	}
}

func parseConanTxt(f *file, _ []byte) {
	section := ""
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = t
			continue
		}
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if section == "[requires]" || section == "[tool_requires]" || section == "[build_requires]" || section == "[test_requires]" {
			addConan(f, t, i+1)
		}
	}
}

func parseConanPy(f *file, _ []byte) {
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "#") {
			continue
		}
		for _, m := range conanRef.FindAllString(t, -1) {
			if strings.HasPrefix(m, `"`) || strings.HasPrefix(m, `'`) {
				addConan(f, m, i+1)
			}
		}
	}
}

func parseVcpkg(f *file, content []byte) {
	var v struct {
		Dependencies []json.RawMessage `json:"dependencies"`
		Features     json.RawMessage   `json:"features"`
		Overrides    []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Semver  string `json:"version-semver"`
			String  string `json:"version-string"`
		} `json:"overrides"`
	}
	if !f.readJSON(content, &v) {
		return
	}
	overridden := map[string]bool{}
	from := f.keyOffset(content, "overrides", 0)
	for _, o := range v.Overrides {
		ver := firstNonEmpty(o.Version, o.Semver, o.String)
		ver = strings.SplitN(ver, "#", 2)[0]
		overridden[o.Name] = true
		f.add("vcpkg", o.Name, ver, ver != "", false, f.lineAt(content, nameOffset(content, o.Name, from)))
	}
	//features have dependencies of their own: a map by name, or a list
	type feature struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	var byName map[string]feature
	var list []feature
	if json.Unmarshal(v.Features, &byName) != nil {
		_ = json.Unmarshal(v.Features, &list)
	}
	for _, x := range byName {
		list = append(list, x)
	}
	for _, x := range list {
		v.Dependencies = append(v.Dependencies, x.Dependencies...)
	}
	deps := f.keyOffset(content, "dependencies", 0)
	if at := f.keyOffset(content, "features", 0); at > 0 && at < deps {
		deps = at
	}
	for _, raw := range v.Dependencies {
		var name, min string
		var obj struct {
			Name string `json:"name"`
			Min  string `json:"version>="`
		}
		if json.Unmarshal(raw, &name) != nil {
			if json.Unmarshal(raw, &obj) != nil {
				continue
			}
			name, min = obj.Name, obj.Min
		}
		if overridden[name] {
			continue
		}
		//without version>= the registry baseline decides: no version to compare
		if min != "" {
			min = ">=" + strings.SplitN(min, "#", 2)[0]
		}
		f.add("vcpkg", name, min, false, false, f.lineAt(content, nameOffset(content, name, deps)))
	}
}

// nameOffset finds "name" as a JSON string value at or after from
func nameOffset(content []byte, name string, from int) int {
	if from < 0 {
		from = 0
	}
	q, _ := json.Marshal(name)
	if i := bytes.Index(content[from:], q); i >= 0 {
		return from + i
	}
	return -1
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
