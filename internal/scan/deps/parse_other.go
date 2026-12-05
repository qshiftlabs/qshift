package deps

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"regexp"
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

var (
	goLine         = regexp.MustCompile(`^go\s+(\d+(?:\.\d+)*)`)
	goRequire      = regexp.MustCompile(`^(?:require\s+)?([A-Za-z0-9._~/-]+\.[A-Za-z0-9._~/-]+)\s+(v[0-9][^\s]*)`)
	goDebugDefault = regexp.MustCompile(`\bdefault=go(\d+(?:\.\d+)*)\b`)
	//fallback when no rule set is given; the same pattern as the go-godebug-pq-off rule
	goGodebugPQ = regexp.MustCompile("\\btls(secp)?mlkem=0\\s*($|[\"'`,])")
)

// godebugOff reports a GODEBUG setting that switches off hybrid ML-KEM, matched with the source rule when there is one
func (f *file) godebugOff(line string) bool {
	if f.set != nil {
		if r := f.set.Get(GodebugRule); r != nil {
			return r.MatchLine(line) >= 0
		}
	}
	return goGodebugPQ.MatchString(line)
}

// oldGoDefault reports a go line or godebug default older than Go 1.24, which keeps tlsmlkem=0
func (f *file) oldGoDefault(v, what string, line int) {
	if compareVersions(v, goFirstHybridTLS) >= 0 {
		return
	}
	f.finding(model.Finding{
		RuleID:      GoDirectiveRule,
		Kind:        model.KindConfig,
		Algorithm:   "classic ECDHE groups only",
		Primitive:   "key-agreement",
		Level:       model.LevelMedium,
		Confidence:  "medium",
		Description: what + " in go.mod keeps the hybrid ML-KEM key exchange of crypto/tls off for programs built from this module (GODEBUG default tlsmlkem=0)",
		CNSA2:       "Hybrid key exchange is the step towards ML-KEM-1024. A library module's go line does not change the programs that import it.",
		Fix:         "Raise the go line and any godebug default to 1.24 or later (go mod edit -go=1.24), or add godebug tlsmlkem=1 to go.mod.",
	}, line)
}

// parseGodebugEnv reads GODEBUG settings in Dockerfiles, .env files and Kubernetes or Compose YAML
func parseGodebugEnv(f *file, _ []byte) {
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "#") || !strings.Contains(t, "mlkem=0") {
			continue
		}
		//the setting is on the GODEBUG line, or on the value line under name: GODEBUG in YAML
		near := strings.Contains(t, "GODEBUG")
		for j := i - 1; j >= 0 && j >= i-2 && !near; j-- {
			near = strings.Contains(f.lines[j], "GODEBUG")
		}
		if near && f.godebugOff(t) {
			f.godebug(i + 1)
		}
	}
}

func parseGoMod(f *file, _ []byte) {
	block := ""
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
			f.oldGoDefault(v, "go "+v, i+1)
		case block == "godebug" || strings.HasPrefix(t, "godebug "):
			if m := goDebugDefault.FindStringSubmatch(t); m != nil {
				f.oldGoDefault(m[1], "godebug default=go"+m[1], i+1)
			}
			if f.godebugOff(t) {
				f.godebug(i + 1)
			}
		case block == "require" || strings.HasPrefix(t, "require "):
			if m := goRequire.FindStringSubmatch(t); m != nil {
				f.add("golang", m[1], m[2], true, false, i+1)
			}
		}
	}
}

// godebug reports tlsmlkem=0 in go.mod with the same rule as in source files
func (f *file) godebug(line int) {
	fd := model.Finding{
		RuleID:      GodebugRule,
		Kind:        model.KindConfig,
		Algorithm:   "classic ECDHE groups only",
		Primitive:   "key-agreement",
		Level:       model.LevelCritical,
		Confidence:  "high",
		Description: "GODEBUG setting that switches off hybrid ML-KEM in crypto/tls",
		CNSA2:       "Disables the post-quantum hybrid key exchange. CNSA 2.0 key establishment: ML-KEM-1024.",
		Fix:         "Remove tlsmlkem=0 / tlssecpmlkem=0 (//go:debug, go.mod godebug, GODEBUG env) once peers are fixed.",
	}
	if f.set != nil {
		if r := f.set.Get(GodebugRule); r != nil {
			fd.Algorithm, fd.Primitive, fd.Level = r.Finding.Algorithm, r.Finding.Primitive, r.Level()
			fd.Confidence, fd.Description, fd.CNSA2, fd.Fix = r.Finding.Confidence, r.Description, r.Finding.CNSA2, r.Finding.Fix
		}
	}
	f.finding(fd, line)
}

// parseMSBuild reads PackageReference / PackageVersion items of project and props files
func parseMSBuild(f *file, content []byte) {
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = false
	var cur struct {
		name, version string
		line          int
		open          bool
	}
	var inVersion bool
	flush := func() {
		if cur.open && cur.name != "" {
			if strings.Contains(cur.version, "$(") {
				//an MSBuild property such as $(BcVersion): the version is set elsewhere, so it is unknown here
				cur.version = ""
			}
			f.add("nuget", cur.name, cur.version, isPlainVersion(cur.version), false, cur.line)
		}
		cur.open = false
	}
	for {
		tok, err := dec.Token()
		if err != nil {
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
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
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
			f.finding(model.Finding{
				RuleID:      RustlsRule,
				Kind:        model.KindConfig,
				Algorithm:   "classic ECDHE groups only",
				Primitive:   "key-agreement",
				Level:       model.LevelMedium,
				Confidence:  "medium",
				Description: "rustls with only the ring crypto provider has no post-quantum key exchange",
				CNSA2:       "Hybrid key exchange is the step towards ML-KEM-1024 in TLS.",
				Fix:         `Use the aws-lc-rs provider: add "aws_lc_rs" (and "prefer-post-quantum" before 0.23.27) to the rustls features, or keep the default features.`,
			}, d.line)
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
	if json.Unmarshal(content, &c) != nil {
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
	if json.Unmarshal(content, &lock) != nil {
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
		Overrides    []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Semver  string `json:"version-semver"`
			String  string `json:"version-string"`
		} `json:"overrides"`
	}
	if json.Unmarshal(content, &v) != nil {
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
	deps := f.keyOffset(content, "dependencies", 0)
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
