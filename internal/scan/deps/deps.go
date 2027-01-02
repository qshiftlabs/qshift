// Package deps reads dependency manifests and lock files and reports crypto libraries
// in versions without post-quantum support.
package deps

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/scan/source"
	"github.com/qshiftlabs/qshift/internal/support"
	"github.com/qshiftlabs/qshift/internal/walk"
)

const maxFileBytes = 16 << 20

//go:embed libraries.yaml
var librariesYAML []byte

// Library is one entry of the library table.
type Library struct {
	ID         string   `yaml:"id"`
	Ecosystems []string `yaml:"ecosystems"`
	Names      []string `yaml:"names"`
	Below      string   `yaml:"below"`
	Level      string   `yaml:"level"`
	Problem    string   `yaml:"problem"`
	Good       string   `yaml:"good"`
	CNSA2      string   `yaml:"cnsa2"`
	Fix        string   `yaml:"fix"`
	// Support names the product in the support table (internal/support), for end-of-support findings
	Support string `yaml:"support"`
	// Imports are the names code imports the library by, when they differ from Names (MarkUsage)
	Imports []string `yaml:"imports"`

	level model.Level
}

// Libraries returns the built-in library table.
func Libraries() ([]*Library, error) {
	var libs []*Library
	dec := yaml.NewDecoder(bytes.NewReader(librariesYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&libs); err != nil {
		return nil, fmt.Errorf("library table: %w", err)
	}
	seen := map[string]bool{}
	for _, l := range libs {
		lvl, err := model.ParseLevel(l.Level)
		if err != nil {
			return nil, fmt.Errorf("library %s: %w", l.ID, err)
		}
		if l.ID == "" || len(l.Ecosystems) == 0 || len(l.Names) == 0 || l.Problem == "" || l.Fix == "" {
			return nil, fmt.Errorf("library %q: id, ecosystems, names, problem and fix are required", l.ID)
		}
		if seen[l.ID] {
			return nil, fmt.Errorf("library %s: duplicate id", l.ID)
		}
		seen[l.ID] = true
		l.level = lvl
	}
	return libs, nil
}

// dep is one package named in a manifest or lock file.
type dep struct {
	eco     string
	name    string
	version string // as written; "" when the file gives none
	exact   bool
	lock    bool // from a lock file, which wins over the manifests in its folder and below
	line    int
	text    string
	//the direct dependency that brings in a package the project does not name itself (npm lock files)
	via string
	// unresolved names the variable the version is in when its value was not found
	unresolved string
}

// file collects what one manifest gives.
type file struct {
	rel   string
	abs   string
	lines []string
	deps  []dep
	extra []model.Finding
	set   *rules.Set
	index map[string]string
	//built on first use by keyOffset and lineAt
	keys     map[string][]int
	newlines []int
	//broken is why the file could not be read to its end
	broken error
}

// textOf gives a manifest as UTF-8: PowerShell writes UTF-16, old XML files name ISO-8859-1
func textOf(content []byte) []byte {
	content = walk.Decode(content)
	if utf8.Valid(content) {
		return content
	}
	out := make([]rune, len(content))
	for i, b := range content {
		out[i] = rune(b)
	}
	return []byte(string(out))
}

// newXML reads XML that textOf already made UTF-8, whatever encoding its header names
func newXML(content []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	return dec
}

// endXML notes an error that stopped the reading before the end
func (f *file) endXML(err error) {
	if err != io.EOF {
		f.broken = fmt.Errorf("not valid XML: %w", err)
	}
}

// readJSON reads a whole JSON manifest
func (f *file) readJSON(content []byte, to any) bool {
	err := json.Unmarshal(content, to)
	if err != nil && len(bytes.TrimSpace(content)) > 0 {
		f.broken = fmt.Errorf("not valid JSON: %w", err)
	}
	return err == nil
}

func (f *file) add(eco, name, version string, exact, lock bool, line int) {
	if name == "" {
		return
	}
	version = strings.TrimSpace(version)
	if version != "" && !exact && isPlainVersion(version) && lock {
		exact = true
	}
	text := ""
	if line > 0 && line <= len(f.lines) {
		text = f.lines[line-1]
	}
	f.deps = append(f.deps, dep{eco: eco, name: name, version: version, exact: exact, lock: lock, line: line, text: text})
}

// finding adds a finding about the manifest itself (go line, GODEBUG, rustls features)
func (f *file) finding(fd model.Finding, line int) {
	fd.Location = model.Location{Path: f.rel, Line: line}
	if line > 0 && line <= len(f.lines) {
		fd.Snippet = source.Snippet(f.lines[line-1])
	}
	f.extra = append(f.extra, fd)
}

// addRef is add for a version written as a variable: ref is its name, version the value when one was found
func (f *file) addRef(eco, name, version, ref string, line int) {
	n := len(f.deps)
	f.add(eco, name, version, isPlainVersion(version), false, line)
	if version == "" && ref != "" && len(f.deps) > n {
		f.deps[n].unresolved = ref
	}
}

// maxAbove is how many folders up a build file is looked for
const maxAbove = 8

// above reads the files with these names in the folder of f and the folders above it, up to the scan root, the nearest
// first: where parent builds keep the versions of their modules
func (f *file) above(names ...string) [][]byte {
	var out [][]byte
	dir, rel := path.Dir(f.absPath()), path.Dir(f.rel)
	for n := 0; n < maxAbove; n++ {
		for _, name := range names {
			p := path.Join(dir, name)
			if p == f.absPath() {
				continue
			}
			if c, ok := f.index[p]; ok {
				p = c
			}
			if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() || st.Size() > maxFileBytes {
				continue
			}
			if b, err := os.ReadFile(p); err == nil {
				out = append(out, textOf(b))
			}
		}
		if rel == "." || rel == "/" || rel == "" {
			break
		}
		dir, rel = path.Dir(dir), path.Dir(rel)
	}
	return out
}

func (f *file) absPath() string { return filepath.ToSlash(f.abs) }

type parser func(f *file, content []byte)

// parserFor picks the reader for a manifest by its name and folder, nil when the file is not one
func parserFor(rel string) parser {
	name := path.Base(rel)
	lower := strings.ToLower(name)
	dir := strings.ToLower(path.Base(path.Dir(rel)))
	if p := osPackageFile(rel); p != nil {
		return p
	}
	switch {
	case lower == "pyproject.toml":
		return parsePyproject
	case lower == "pipfile":
		return parsePipfile
	case lower == "setup.py":
		return parseSetupPy
	case lower == "setup.cfg":
		return parseSetupCfg
	case lower == "pipfile.lock":
		return parsePipfileLock
	case lower == "poetry.lock", lower == "uv.lock", lower == "pdm.lock":
		return parsePackageLockTOML("pypi")
	case lower == "pylock.toml" || strings.HasPrefix(lower, "pylock.") && strings.HasSuffix(lower, ".toml"):
		return parsePackageLockTOML("pypi")
	case condaFile.MatchString(lower):
		return parseConda
	case (strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".in")) && (strings.Contains(lower, "requirements") || strings.HasPrefix(lower, "constraints") || dir == "requirements"):
		return parseRequirements
	case lower == "package.json":
		return parsePackageJSON
	case lower == "package-lock.json", lower == "npm-shrinkwrap.json":
		return parsePackageLock
	case lower == "yarn.lock":
		return parseYarnLock
	case lower == "pnpm-lock.yaml":
		return parsePnpmLock
	case lower == "pom.xml":
		return parsePom
	case lower == "gradle.lockfile":
		return parseGradleLock
	case strings.HasSuffix(lower, ".gradle"), strings.HasSuffix(lower, ".gradle.kts"):
		return parseGradle
	case strings.HasSuffix(lower, ".versions.toml"):
		return parseVersionCatalog
	case lower == "go.mod":
		return parseGoMod
	case strings.HasSuffix(lower, ".csproj"), strings.HasSuffix(lower, ".fsproj"), strings.HasSuffix(lower, ".vbproj"),
		strings.HasSuffix(lower, ".props"), lower == "directory.build.targets":
		return parseMSBuild
	case lower == "packages.config":
		return parsePackagesConfig
	case lower == "cargo.toml":
		return parseCargoToml
	case lower == "cargo.lock":
		return parsePackageLockTOML("cargo")
	case lower == "composer.json":
		return parseComposerJSON
	case lower == "composer.lock":
		return parseComposerLock
	case lower == "conan.lock":
		return parseConanLock
	case lower == "conanfile.txt":
		return parseConanTxt
	case lower == "conanfile.py":
		return parseConanPy
	case lower == "vcpkg.json":
		return parseVcpkg
	case lower == "mix.lock":
		return parseMixLock
	case lower == "rebar.lock":
		return parseRebarLock
	case lower == "mix.exs":
		return parseMixExs
	case lower == "rebar.config":
		return parseRebarConfig
	case strings.HasSuffix(lower, ".rockspec"):
		return parseRockspec
	case lower == "luarocks.lock":
		return parseLuarocksLock
	case lower == "pubspec.lock":
		return parsePubspecLock
	case lower == "pubspec.yaml":
		return parsePubspecYAML
	case lower == "gemfile.lock", lower == "gems.locked":
		return parseGemfileLock
	case lower == "gemfile", lower == "gems.rb", strings.HasSuffix(lower, ".gemspec"):
		return parseGemfile
	case lower == "package.resolved":
		return parsePackageResolved
	case lower == "package.swift":
		return parsePackageSwift
	case lower == "podfile.lock":
		return parsePodfileLock
	case lower == "podfile":
		return parsePodfile
	case lower == "bun.lock":
		return parseBunLock
	case lower == "packages.lock.json":
		return parseNugetLock
	}
	return nil
}

// godebugFile names files that may set the GODEBUG environment of a Go program: Dockerfiles, .env files,
// Kubernetes and Compose YAML. They are read only when they contain a GODEBUG setting.
func godebugFile(lower string) bool {
	ext := path.Ext(lower)
	return lower == "dockerfile" || lower == "containerfile" || strings.HasPrefix(lower, "dockerfile.") || ext == ".dockerfile" ||
		lower == ".env" || strings.HasPrefix(lower, ".env.") || ext == ".env" || ext == ".yaml" || ext == ".yml"
}

// Wanted reports whether a file is a manifest or lock file this scanner reads.
func Wanted(rel string) bool {
	rel = filepath.ToSlash(rel)
	return parserFor(rel) != nil || godebugFile(strings.ToLower(path.Base(rel)))
}

// Options control a dependency scan.
type Options struct {
	// IgnoreDirs are folder names skipped anywhere, matched case-insensitively
	IgnoreDirs []string
	// Exclude skips files and folders by their slash path relative to the root
	Exclude func(rel string, dir bool) bool
	// OnSkip is told about folders and files that could not be read or are too big
	OnSkip func(rel string, err error)
	// Index maps build files (absolute slash paths) to the copy to read in their place, "" for none at all
	Index map[string]string
	// OnRead is told the path of every file read
	OnRead func(rel string)
	// Now is the date end of support is judged at; zero means today
	Now time.Time
}

// Scan walks root, reads every manifest and lock file and returns findings plus the number of files read.
// set gives the rules that manifest settings reuse (GODEBUG in go.mod); it may be nil.
func Scan(root string, set *rules.Set, opts Options) ([]model.Finding, int, error) {
	list, err := walk.List(root, walk.Options{IgnoreDirs: opts.IgnoreDirs, Exclude: opts.Exclude, OnSkip: opts.OnSkip})
	if err != nil {
		return nil, 0, err
	}
	return ScanFiles(list, set, opts)
}

// ScanFiles reads the manifest and lock files among files, a list from walk.List. opts.IgnoreDirs and
// opts.Exclude are left to the list.
func ScanFiles(list []walk.File, set *rules.Set, opts Options) ([]model.Finding, int, error) {
	libs, err := Libraries()
	if err != nil {
		return nil, 0, err
	}
	var wanted []walk.File
	for _, f := range list {
		if parserFor(f.Rel) != nil || godebugFile(strings.ToLower(f.Entry.Name())) {
			wanted = append(wanted, f)
		}
	}
	var files []*file
	walk.Read(wanted, maxFileBytes, opts.OnSkip, func(wf walk.File, content []byte) {
		parse := parserFor(wf.Rel)
		if parse == nil {
			if !bytes.Contains(walk.Decode(content), []byte("GODEBUG")) {
				return
			}
			parse = parseGodebugEnv
		}
		content = textOf(content)
		f := &file{rel: wf.Rel, abs: cmp.Or(wf.At, wf.Path), lines: splitLines(content), set: set, index: opts.Index}
		parse(f, content)
		if f.broken != nil && opts.OnSkip != nil {
			opts.OnSkip(wf.Rel, f.broken)
		}
		files = append(files, f)
		if opts.OnRead != nil {
			opts.OnRead(wf.Rel)
		}
	})
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	return evaluate(files, libs, now), len(files), nil
}

// evaluate drops manifest entries a lock file covers and checks the rest against the library table
func evaluate(files []*file, libs []*Library, now time.Time) []model.Finding {
	byName := map[string]*Library{}
	for _, l := range libs {
		for _, eco := range l.Ecosystems {
			for _, n := range l.Names {
				byName[eco+"\x00"+normName(eco, n)] = l
			}
		}
	}
	//lock files win over the manifests in their folder, and below it for tools with workspaces
	locked := map[string][]lockDir{}
	for _, f := range files {
		below := workspaceLocks[strings.ToLower(path.Base(f.rel))]
		for _, d := range f.deps {
			if d.lock {
				key := d.eco + "\x00" + normName(d.eco, d.name)
				locked[key] = append(locked[key], lockDir{dir: path.Dir(f.rel), below: below, version: d.version})
			}
		}
	}

	//requirements.txt made from requirements.in decides, like a lock file
	compiled := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f.rel, ".txt") {
			for _, d := range f.deps {
				if d.exact {
					compiled[path.Dir(f.rel)+"\x00"+normName(d.eco, d.name)] = true
				}
			}
		}
	}

	var out []model.Finding
	seen := map[string]bool{}
	for _, f := range files {
		out = append(out, f.extra...)
		for _, d := range f.deps {
			key := d.eco + "\x00" + normName(d.eco, d.name)
			lib := byName[key]
			if lib == nil {
				continue
			}
			if !d.lock && coveredBy(locked[key], path.Dir(f.rel), d) {
				continue
			}
			if strings.HasSuffix(f.rel, ".in") && compiled[path.Dir(f.rel)+"\x00"+normName(d.eco, d.name)] {
				continue
			}
			var found []model.Finding
			if fd, ok := check(lib, d); ok {
				found = append(found, fd)
			}
			if fd, ok := endOfSupport(lib, d, now); ok {
				found = append(found, fd)
			}
			for _, fd := range found {
				//libssl3 and openssl of one system are one finding
				who := d.name
				if osEcosystems[d.eco] {
					who = lib.ID
				}
				id := fd.RuleID + "\x00" + f.rel + "\x00" + who + "\x00" + d.version
				if seen[id] {
					continue
				}
				seen[id] = true
				fd.Location = model.Location{Path: f.rel, Line: d.line}
				fd.Snippet = source.Snippet(d.text)
				if d.via != "" {
					addSentence(&fd, "It comes in with "+d.via+" (npm ls "+d.name+" shows every path).")
				}
				out = append(out, fd)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Location, out[j].Location
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
	return out
}

// Lock files of tools with workspaces, which also pin the packages of manifests in folders below them.
// Others (poetry.lock, Pipfile.lock, composer.lock) belong to the project in their own folder only.
var workspaceLocks = map[string]bool{"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"cargo.lock": true, "uv.lock": true, "bun.lock": true}

type lockDir struct {
	dir     string
	below   bool
	version string
}

// coveredBy reports whether a lock file decides the version of a dependency: one in its folder or, for tools with
// workspaces, above it. A lock that holds only versions the manifest does not allow belongs to another project.
func coveredBy(locks []lockDir, dir string, d dep) bool {
	covered := false
	for _, l := range locks {
		if l.dir != dir && !(l.below && (l.dir == "." || strings.HasPrefix(dir, l.dir+"/"))) {
			continue
		}
		if allows(d, l.version) {
			return true
		}
		//in its own folder the lock is out of date at most
		covered = covered || l.dir == dir && !d.exact
	}
	return covered
}

// allows reports whether a manifest entry can mean this version; true when that is not clear
func allows(d dep, version string) bool {
	if d.version == "" || version == "" {
		return true
	}
	if d.exact {
		v := strings.TrimLeft(d.version, "= v")
		//a plain version is the lowest one for Gradle and NuGet, the lock has what was taken
		if d.eco == "maven" || d.eco == "nuget" {
			return compareVersions(v, version) <= 0
		}
		return compareVersions(v, version) == 0
	}
	if d.eco != "cargo" && d.eco != "npm" {
		return true
	}
	//^1.2, 1.2 (Cargo) and ~1.2 stay within the first number that is not 0
	m := caretSpec.FindStringSubmatch(strings.TrimSpace(d.version))
	if m == nil || d.eco == "npm" && m[1] == "" {
		return true
	}
	want, have := strings.Split(m[2], "."), strings.Split(version, ".")
	for i := 0; i < len(want) && i < len(have); i++ {
		if want[i] != have[i] {
			return false
		}
		if want[i] != "0" {
			return true
		}
	}
	return true
}

var caretSpec = regexp.MustCompile(`^([\^~]?)\s*(\d+(?:\.\d+){0,2})$`)

func packageInfo(d dep) *model.PackageInfo {
	return &model.PackageInfo{Ecosystem: d.eco, Name: d.name, Version: d.version, Exact: d.exact, PURL: purl(d), Via: d.via}
}

// addSentence puts text after the description, closing the sentence before it
func addSentence(fd *model.Finding, text string) {
	if d := fd.Description; d != "" && !strings.HasSuffix(d, ".") {
		fd.Description += "."
	}
	fd.Description += " " + text
}

// check grades one dependency against its library entry; ok is false when there is nothing to say
func check(lib *Library, d dep) (model.Finding, bool) {
	label := d.name
	if d.version != "" {
		label += " " + d.version
	}
	fd := model.Finding{
		RuleID:    lib.ID,
		Kind:      model.KindDependency,
		Algorithm: label,
		Primitive: "library",
		CNSA2:     lib.CNSA2,
		Fix:       lib.Fix,
		Package:   packageInfo(d),
	}
	if lib.Below == "" {
		fd.Level, fd.Confidence, fd.Description = lib.level, "high", lib.Problem
		return fd, true
	}
	if d.unresolved != "" {
		fd.Level, fd.Confidence = model.LevelInfo, "low"
		fd.Description = "The version is in " + d.unresolved + ", whose value was not found here: versions before " + lib.Below + " " + lib.Problem
		return fd, true
	}
	if d.version == "" {
		//not pinned: the newest release is installed, which has the support
		return fd, false
	}
	low, ok := lowerBound(d.version)
	if !ok {
		return fd, false
	}
	if compareVersions(low, lib.Below) >= 0 {
		if lib.Good == "" {
			return fd, false
		}
		fd.RuleID = lib.ID + "-ok"
		fd.Level, fd.Confidence, fd.Description = model.LevelOK, "high", lib.Good
		fd.Fix, fd.CNSA2 = "None needed.", ""
		return fd, true
	}
	fd.Level = lib.level
	if d.exact {
		fd.Confidence = "high"
		fd.Description = "Versions before " + lib.Below + " " + lib.Problem
	} else {
		fd.Confidence = "medium"
		fd.Description = "The range allows versions before " + lib.Below + ", which " + lib.Problem
	}
	return fd, true
}

// endOfSupport is a finding for a pinned version whose release branch gets no more security fixes.
func endOfSupport(lib *Library, d dep, now time.Time) (model.Finding, bool) {
	if lib.Support == "" || d.version == "" || !d.exact || osEcosystems[d.eco] {
		return model.Finding{}, false
	}
	st, ok := support.Check(lib.Support, d.version, now)
	if !ok || !st.Ended {
		return model.Finding{}, false
	}
	return model.Finding{
		RuleID:      "dep-end-of-support",
		Kind:        model.KindDependency,
		Level:       model.LevelHigh,
		Confidence:  "high",
		Algorithm:   d.name + " " + d.version,
		Primitive:   "library",
		Description: st.Sentence(d.version) + " Known flaws found after that stay open.",
		Fix:         "Move to a supported branch: " + st.Upgrade + ".",
		CNSA2:       "Weak today: a library without security fixes. The supported branches are also the ones with post-quantum support.",
		Package:     packageInfo(d),
	}, true
}

// normName folds names the way the ecosystem compares them
func normName(eco, name string) string {
	switch eco {
	case "pypi":
		n := strings.ToLower(name)
		return strings.NewReplacer("_", "-", ".", "-").Replace(n)
	case "nuget", "composer", "conan", "vcpkg", "swift", "cocoapods":
		return strings.ToLower(name)
	}
	return name
}

// purl builds a package URL for exact versions (and without version for ranges)
func purl(d dep) string {
	typ := map[string]string{"pypi": "pypi", "npm": "npm", "maven": "maven", "nuget": "nuget", "golang": "golang",
		"cargo": "cargo", "composer": "composer", "conan": "conan", "hex": "hex", "pub": "pub", "rubygems": "gem", "cocoapods": "cocoapods", "luarocks": "luarocks"}[d.eco]
	if typ == "" {
		return ""
	}
	name := d.name
	switch d.eco {
	case "pypi":
		name = normName("pypi", name)
	case "npm":
		name = strings.Replace(name, "@", "%40", 1)
	case "maven":
		name = strings.Replace(name, ":", "/", 1)
	}
	p := "pkg:" + typ + "/" + name
	if d.exact && d.version != "" {
		p += "@" + d.version
	}
	return p
}
