package deps

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// pep508 splits "name[extras] spec ; marker" into name and spec
var pep508 = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)

// addRequirement adds one PEP 508 requirement string
func addRequirement(f *file, req string, line int) {
	req = strings.TrimSpace(strings.SplitN(req, ";", 2)[0])
	m := pep508.FindStringSubmatch(req)
	if m == nil {
		return
	}
	spec := strings.TrimSpace(m[2])
	//a sentence that starts with the name of a library
	if spec != "" && !strings.ContainsAny(spec[:1], "<>=!~@(^*0123456789") {
		return
	}
	if strings.HasPrefix(spec, "@") {
		//direct URL: no version to compare
		spec = ""
	}
	exact := strings.HasPrefix(spec, "==") && !strings.Contains(spec, ",") && !strings.Contains(spec, "*")
	if exact {
		spec = strings.TrimSpace(strings.TrimLeft(spec, "="))
	}
	f.add("pypi", m[1], spec, exact, false, line)
}

func parseRequirements(f *file, _ []byte) {
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if j := strings.Index(t, " #"); j >= 0 {
			t = t[:j]
		}
		t = strings.TrimSpace(strings.TrimSuffix(t, "\\"))
		if t == "" || t[0] == '#' || t[0] == '-' {
			continue
		}
		//hashes after the requirement: "pkg==1.0 --hash=sha256:..."
		if j := strings.Index(t, " --"); j >= 0 {
			t = t[:j]
		}
		addRequirement(f, t, i+1)
	}
}

// setupReq is a quoted requirement with a version operator, as in install_requires=["cryptography>=42"]
var setupReq = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*(?:===|==|>=|<=|~=|!=|>|<)[^"']*)["']`)

var (
	//install_requires=[...], requirements = [...], extras_require={...}
	setupList = regexp.MustCompile(`\w*(?i:require)\w*\s*=\s*[\[({]`)
	//a name alone, not the key of a dict
	setupName = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?)["']\s*([^\s]?)`)
)

// parseSetupPy takes quoted strings with a version operator, and names without one only inside a list of requirements,
// so a name mentioned elsewhere is not a dependency
func parseSetupPy(f *file, _ []byte) {
	depth := 0
	for i, raw := range f.lines {
		if strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		for _, m := range setupReq.FindAllStringSubmatch(raw, -1) {
			addRequirement(f, m[1], i+1)
		}
		list := raw
		if depth <= 0 {
			at := setupList.FindStringIndex(raw)
			if at == nil {
				continue
			}
			list, depth = raw[at[1]-1:], 0
		}
		//what is behind the list on its last line is none of it
		for k := 0; k < len(list); k++ {
			switch list[k] {
			case '[', '(', '{':
				depth++
			case ']', ')', '}':
				depth--
			}
			if depth <= 0 {
				list = list[:k+1]
				break
			}
		}
		for _, m := range setupName.FindAllStringSubmatch(list, -1) {
			if m[2] != ":" {
				addRequirement(f, m[1], i+1)
			}
		}
	}
}

var (
	condaFile = regexp.MustCompile(`^(?:.*[_-])?(?:environment|conda|env)(?:[_-].*)?\.ya?ml$`)
	//- cryptography=41.0.0=py311h or - conda-forge::cryptography>=41
	condaDep = regexp.MustCompile(`^\s*-\s+["']?(?:[\w./-]+::)?([A-Za-z0-9][A-Za-z0-9._-]*)\s*([=<>!~][^"'#]*)?["']?\s*(?:#.*)?$`)
)

// parseConda reads a conda environment: the list under dependencies and the one of pip inside it
func parseConda(f *file, content []byte) {
	if !bytes.Contains(content, []byte("dependencies:")) {
		return
	}
	in := false
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if t == "" || t[0] == '#' {
			continue
		}
		if raw[0] != ' ' && raw[0] != '-' {
			in = strings.HasPrefix(t, "dependencies:")
			continue
		}
		m := condaDep.FindStringSubmatch(raw)
		if !in || m == nil {
			continue
		}
		spec := strings.TrimSpace(m[2])
		if strings.HasPrefix(spec, "=") && !strings.HasPrefix(spec, "==") {
			//name=version or name=version=build
			spec = "==" + strings.SplitN(spec[1:], "=", 2)[0]
		}
		addRequirement(f, m[1]+spec, i+1)
	}
}

// parseSetupCfg reads install_requires, extras_require and tests_require under [options] sections
func parseSetupCfg(f *file, _ []byte) {
	section, inList := "", false
	for i, raw := range f.lines {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section, inList = t, false
			continue
		}
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		indented := raw != strings.TrimLeft(raw, " \t")
		if !indented {
			key, value, ok := strings.Cut(t, "=")
			key = strings.TrimSpace(key)
			inList = ok && (section == "[options.extras_require]" ||
				(section == "[options]" && (key == "install_requires" || key == "tests_require" || key == "setup_requires")))
			if inList && strings.TrimSpace(value) != "" {
				addRequirement(f, value, i+1)
			}
			continue
		}
		if inList {
			addRequirement(f, t, i+1)
		}
	}
}

func parsePyproject(f *file, content []byte) {
	for _, e := range parseTOML(content) {
		switch {
		//PEP 621 and PEP 735 lists of requirement strings
		case e.table == "project" && e.key == "dependencies",
			e.table == "project.optional-dependencies",
			e.table == "dependency-groups",
			e.table == "build-system" && e.key == "requires",
			strings.HasPrefix(e.table, "tool.uv") && (e.key == "dev-dependencies" || e.key == "constraint-dependencies" || e.key == "override-dependencies"):
			for _, s := range e.strs {
				addRequirement(f, s.text, s.line)
			}
		//Poetry tables: name = "^1.0" or name = { version = "^1.0" }
		case strings.HasPrefix(e.table, "tool.poetry") && strings.HasSuffix(e.table, "dependencies"):
			addPoetry(f, e)
		//[tool.poetry.dependencies.cryptography] with version = "^1.0" below
		case strings.HasPrefix(e.table, "tool.poetry") && e.key == "version":
			if _, name, ok := strings.Cut(e.table, "dependencies."); ok {
				e.key = strings.Trim(name, `"'`)
				addPoetry(f, e)
			}
		}
	}
}

// pyVersion is the version of a Poetry or Pipfile entry: "1.2" or { version = "1.2" }; "*" (any) gives ""
func (e tomlEntry) pyVersion() string {
	v, ok := e.str()
	if !ok {
		//several entries, one per Python version: the lowest counts
		for _, one := range e.inlineFields("version") {
			a, okA := lowerBound(one)
			b, okB := lowerBound(v)
			if v == "" || okA && okB && compareVersions(a, b) < 0 {
				v = one
			}
		}
	}
	if v == "*" {
		return ""
	}
	return v
}

func addPoetry(f *file, e tomlEntry) {
	if strings.EqualFold(e.key, "python") {
		return
	}
	v := e.pyVersion()
	//a bare version in Poetry means exactly that version
	f.add("pypi", e.key, v, isPlainVersion(v), false, e.line)
}

func parsePipfile(f *file, content []byte) {
	for _, e := range parseTOML(content) {
		if e.table != "packages" && e.table != "dev-packages" {
			continue
		}
		v := e.pyVersion()
		exact := strings.HasPrefix(v, "==")
		if exact {
			v = strings.TrimLeft(v, "=")
		}
		f.add("pypi", e.key, v, exact, false, e.line)
	}
}

func parsePipfileLock(f *file, content []byte) {
	var lock map[string]json.RawMessage
	if !f.readJSON(content, &lock) {
		return
	}
	for _, section := range []string{"default", "develop"} {
		var pkgs map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(lock[section], &pkgs) != nil {
			continue
		}
		from := f.keyOffset(content, section, 0)
		for name, p := range pkgs {
			v := strings.TrimLeft(p.Version, "=")
			f.add("pypi", name, v, v != "", true, f.lineAt(content, f.keyOffset(content, name, from)))
		}
	}
}

// parsePackageLockTOML reads [[package]] name / version blocks (poetry.lock, uv.lock, pdm.lock, Cargo.lock)
func parsePackageLockTOML(eco string) parser {
	return func(f *file, content []byte) {
		type pkg struct {
			name, version string
			line          int
		}
		blocks := map[int]*pkg{}
		var order []int
		for _, e := range parseTOML(content) {
			if e.table != "package" && e.table != "packages" {
				continue
			}
			p := blocks[e.block]
			if p == nil {
				p = &pkg{}
				blocks[e.block] = p
				order = append(order, e.block)
			}
			v, _ := e.str()
			switch e.key {
			case "name":
				p.name, p.line = v, e.line
			case "version":
				p.version = v
			}
		}
		for _, b := range order {
			p := blocks[b]
			f.add(eco, p.name, p.version, p.version != "", true, p.line)
		}
	}
}
