package deps

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Ruby gems (Gemfile.lock pins, Gemfile and *.gemspec name them), Swift packages (Package.resolved pins,
// Package.swift names them), CocoaPods (Podfile.lock pins, Podfile names them), bun.lock and NuGet packages.lock.json
var (
	//four spaces under specs: "    jwt (2.7.1)", "    nokogiri (1.16.0-x86_64-linux)"
	gemLockSpec = regexp.MustCompile(`^    ([A-Za-z0-9][A-Za-z0-9_.-]*) \(([^)]+)\)$`)
	//gem "jwt", "~> 2.7"
	gemfileDep = regexp.MustCompile(`^\s*gem\s*\(?\s*['"]([A-Za-z0-9][A-Za-z0-9_.-]*)['"](?:\s*,\s*['"]([^'"]+)['"])?`)
	//spec.add_dependency "rbnacl", "~> 7.1"
	gemspecDep = regexp.MustCompile(`\badd_(?:runtime_|development_)?dependency\s*\(?\s*['"]([A-Za-z0-9][A-Za-z0-9_.-]*)['"](?:\s*,\s*['"]([^'"]+)['"])?`)
	//a platform suffix after the version: 1.16.0-x86_64-linux, 2.1.0-java
	gemPlatform = regexp.MustCompile(`-[a-z][a-z0-9_-]*$`)

	//"identity" : "swift-crypto" (version 2 and 3), "package": "swift-crypto" (version 1)
	resolvedName    = regexp.MustCompile(`"(?:identity|package)"\s*:\s*"([^"]+)"`)
	resolvedVersion = regexp.MustCompile(`"version"\s*:\s*"([^"]+)"`)
	//.package(url: "https://github.com/apple/swift-crypto.git", from: "4.0.0")
	swiftPackage = regexp.MustCompile(`\.package\s*\(\s*(?:name:\s*"[^"]*"\s*,\s*)?url:\s*"([^"]+)"\s*,\s*(?:(from|exact):\s*"([^"]+)"|\.(?:upToNextMajor|upToNextMinor|exact)\s*\(\s*(?:from:\s*)?"([^"]+)"|"([^"]+)"\s*\.\.)`)

	//"  - CryptoSwift (1.8.3)", "  - Firebase/Core (10.0.0):"
	podLockSpec = regexp.MustCompile(`^  - "?([A-Za-z0-9][A-Za-z0-9_.+-]*)(?:/[^ "]*)? \(([^)]+)\)"?:?$`)
	//pod 'CryptoSwift', '~> 1.8'
	podfileDep = regexp.MustCompile(`^\s*pod\s+['"]([A-Za-z0-9][A-Za-z0-9_.+-]*)(?:/[^'"]*)?['"](?:\s*,\s*['"]([^'"]+)['"])?`)

	//"node-forge": ["node-forge@1.3.1", "", {...}, "sha512-..."]
	bunLockPkg = regexp.MustCompile(`^\s*"[^"]+"\s*:\s*\[\s*"((?:@[^@"/]+/)?[^@"]+)@([^"]+)"`)
)

func parseGemfileLock(f *file, _ []byte) {
	in := false
	for i, raw := range f.lines {
		if raw != "" && raw[0] != ' ' {
			//GEM, GIT and PATH sources list gems under specs:; PLATFORMS, DEPENDENCIES and BUNDLED WITH do not
			in = raw == "GEM" || raw == "GIT" || raw == "PATH"
			continue
		}
		if !in {
			continue
		}
		if m := gemLockSpec.FindStringSubmatch(raw); m != nil {
			f.add("rubygems", m[1], gemPlatform.ReplaceAllString(m[2], ""), true, true, i+1)
		}
	}
}

func parseGemfile(f *file, _ []byte) {
	re := gemfileDep
	if strings.HasSuffix(strings.ToLower(f.rel), ".gemspec") {
		re = gemspecDep
	}
	for i, raw := range f.lines {
		if strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if m := re.FindStringSubmatch(raw); m != nil {
			f.add("rubygems", m[1], m[2], isPlainVersion(m[2]), false, i+1)
		}
	}
}

func parsePackageResolved(f *file, _ []byte) {
	name, at := "", 0
	for i, raw := range f.lines {
		if m := resolvedName.FindStringSubmatch(raw); m != nil {
			name, at = m[1], i+1
		} else if m := resolvedVersion.FindStringSubmatch(raw); m != nil && name != "" {
			f.add("swift", name, m[1], true, true, at)
			name = ""
		}
	}
}

func parsePackageSwift(f *file, _ []byte) {
	//one call often goes over several lines
	lines := make([]string, len(f.lines))
	for i, raw := range f.lines {
		if !strings.HasPrefix(strings.TrimSpace(raw), "//") {
			lines[i] = raw
		}
	}
	text := strings.Join(lines, "\n")
	for _, at := range swiftPackage.FindAllStringSubmatchIndex(text, -1) {
		m := make([]string, len(at)/2)
		for k := range m {
			if at[2*k] >= 0 {
				m[k] = text[at[2*k]:at[2*k+1]]
			}
		}
		name := strings.TrimSuffix(path.Base(strings.TrimSuffix(m[1], "/")), ".git")
		version := firstNonEmpty(m[3], m[4], m[5])
		f.add("swift", name, version, m[2] == "exact" || strings.Contains(m[0], ".exact"), false, 1+strings.Count(text[:at[2]], "\n"))
	}
}

func parsePodfileLock(f *file, _ []byte) {
	in := false
	for i, raw := range f.lines {
		if raw != "" && raw[0] != ' ' {
			in = raw == "PODS:"
			continue
		}
		if !in {
			continue
		}
		if m := podLockSpec.FindStringSubmatch(raw); m != nil {
			f.add("cocoapods", m[1], m[2], true, true, i+1)
		}
	}
}

func parsePodfile(f *file, _ []byte) {
	for i, raw := range f.lines {
		if strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if m := podfileDep.FindStringSubmatch(raw); m != nil {
			f.add("cocoapods", m[1], m[2], isPlainVersion(m[2]), false, i+1)
		}
	}
}

func parseBunLock(f *file, _ []byte) {
	for i, raw := range f.lines {
		if m := bunLockPkg.FindStringSubmatch(raw); m != nil && !strings.Contains(m[2], ":") {
			f.add("npm", m[1], m[2], true, true, i+1)
		}
	}
}

// entryOffset finds "name": { at or after from; the same name with a version is only what another package asks for
func entryOffset(content []byte, name string, from int) int {
	for at := nameOffset(content, name, from); at >= 0; at = nameOffset(content, name, at+1) {
		rest := bytes.TrimLeft(content[at+len(name)+2:], " \t\r\n")
		if bytes.HasPrefix(rest, []byte(":")) && bytes.HasPrefix(bytes.TrimLeft(rest[1:], " \t\r\n"), []byte("{")) {
			return at
		}
	}
	return nameOffset(content, name, from)
}

func parseNugetLock(f *file, content []byte) {
	var lock struct {
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if !f.readJSON(content, &lock) {
		return
	}
	for framework, pkgs := range lock.Dependencies {
		from := nameOffset(content, framework, 0)
		for name, p := range pkgs {
			if p.Resolved != "" {
				f.add("nuget", name, p.Resolved, true, true, f.lineAt(content, entryOffset(content, name, from)))
			}
		}
	}
	sort.SliceStable(f.deps, func(i, j int) bool { return f.deps[i].line < f.deps[j].line })
}
