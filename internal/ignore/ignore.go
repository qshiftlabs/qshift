// Package ignore reads .gitignore files the way git applies them, so a scan skips what the repository ignores
// (build output, bundles, local caches). It reads the files itself and never runs git. Files git still tracks
// are never ignored, so a key committed before *.key went into .gitignore is still scanned.
package ignore

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

type rule struct {
	re      *regexp.Regexp
	negate  bool
	dirOnly bool
	// base is the slash path of the folder holding the .gitignore, relative to the repository top ("" = top)
	base string
	// name rules have no slash and match the last path element at any depth
	name bool
}

// Matcher answers whether a path below the scan root is ignored by git
type Matcher struct {
	top string
	// prefix is the scan root relative to top, "" or ending in "/"
	prefix string
	mu     sync.Mutex
	cache  map[string][]rule
	// tracked are the files in the git index and trackedDirs their folders, slash paths relative to top
	tracked, trackedDirs map[string]bool
	// nested are the repositories below this one (submodules), by folder; nil for a folder that is none
	nested map[string]*Matcher
}

// New makes a matcher for root: it reads .git/info/exclude and the .gitignore files from the repository top
// down to root and below it. Outside a git repository only the .gitignore files at and below root count.
func New(root string) *Matcher {
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	top := abs
	for dir := abs; ; {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			top = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	prefix, _ := filepath.Rel(top, abs)
	prefix = filepath.ToSlash(prefix)
	if prefix == "." {
		prefix = ""
	} else {
		prefix += "/"
	}
	m := &Matcher{top: top, prefix: prefix, cache: map[string][]rule{}, tracked: trackedPaths(top), trackedDirs: map[string]bool{}, nested: map[string]*Matcher{}}
	for f := range m.tracked {
		for d := path.Dir(f); d != "." && !m.trackedDirs[d]; d = path.Dir(d) {
			m.trackedDirs[d] = true
		}
	}
	_, common := gitDirs(top)
	if data, err := os.ReadFile(filepath.Join(common, "info", "exclude")); err == nil {
		m.cache["\x00exclude"] = parse(string(data), "")
	}
	return m
}

// Ignored reports whether rel (slash path relative to the scan root) is ignored; dir says it is a folder
func (m *Matcher) Ignored(rel string, dir bool) bool {
	full := m.prefix + rel
	if full == ".git" || strings.HasPrefix(full, ".git/") {
		return false
	}
	//a submodule has rules and an index of its own
	if sub, rest := m.below(full); sub != nil {
		return sub.Ignored(rest, dir)
	}
	//the index names the folder of a submodule like a file
	if dir && m.trackedDirs[full] || m.tracked[full] {
		return false
	}
	//an ignored folder kept open for its tracked files still hides everything else in it
	if !dir {
		for d := path.Dir(full); d != "."; d = path.Dir(d) {
			if m.trackedDirs[d] && m.ignored(d, true) {
				return true
			}
		}
	}
	return m.ignored(full, dir)
}

// below gives the repository inside this one that full is in, and its path there
func (m *Matcher) below(full string) (*Matcher, string) {
	for i := strings.IndexByte(full, '/'); i > 0; {
		dir := full[:i]
		m.mu.Lock()
		sub, known := m.nested[dir]
		m.mu.Unlock()
		if !known {
			at := filepath.Join(m.top, filepath.FromSlash(dir))
			if _, err := os.Stat(filepath.Join(at, ".git")); err == nil {
				sub = New(at)
			}
			m.mu.Lock()
			m.nested[dir] = sub
			m.mu.Unlock()
		}
		if sub != nil {
			return sub, full[i+1:]
		}
		next := strings.IndexByte(full[i+1:], '/')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return nil, ""
}

// ignored applies the .gitignore rules to full (slash path relative to the repository top)
func (m *Matcher) ignored(full string, dir bool) bool {
	//rules from the top down: info/exclude first, then each folder's .gitignore, the last match wins
	sets := [][]rule{m.rules("\x00exclude")}
	parts := strings.Split(full, "/")
	for i := range parts {
		sets = append(sets, m.rules(strings.Join(parts[:i], "/")))
	}
	ignored := false
	for _, set := range sets {
		for _, r := range set {
			if r.dirOnly && !dir {
				continue
			}
			if r.match(full, parts[len(parts)-1]) {
				ignored = !r.negate
			}
		}
	}
	return ignored
}

func (m *Matcher) rules(dir string) []rule {
	m.mu.Lock()
	rs, ok := m.cache[dir]
	m.mu.Unlock()
	if ok {
		return rs
	}
	//read without the lock so the folders of a parallel walk load their .gitignore files at the same time
	if data, err := os.ReadFile(filepath.Join(m.top, filepath.FromSlash(dir), ".gitignore")); err == nil {
		rs = parse(string(data), dir)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if cached, ok := m.cache[dir]; ok {
		return cached
	}
	m.cache[dir] = rs
	return rs
}

func (r rule) match(full, last string) bool {
	rel := full
	if r.base != "" {
		if !strings.HasPrefix(full, r.base+"/") {
			return false
		}
		rel = full[len(r.base)+1:]
	}
	if r.name {
		return r.re.MatchString(last)
	}
	return r.re.MatchString(rel)
}

func parse(text, base string) []rule {
	var out []rule
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasSuffix(line, `\ `) {
			line = strings.TrimRight(line, " \t")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := rule{base: base}
		if strings.HasPrefix(line, "!") {
			r.negate = true
			line = line[1:]
		} else if strings.HasPrefix(line, `\!`) || strings.HasPrefix(line, `\#`) {
			line = line[1:]
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly = true
			line = strings.TrimRight(line, "/")
		}
		if line == "" {
			continue
		}
		r.name = !strings.Contains(line, "/")
		line = strings.TrimPrefix(line, "/")
		re, err := regexp.Compile("^" + globToRegexp(line) + "$")
		if err != nil {
			continue
		}
		r.re = re
		out = append(out, r)
	}
	return out
}

func globToRegexp(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch {
		case strings.HasPrefix(g[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 2
		case strings.HasPrefix(g[i:], "/**") && i+3 == len(g):
			b.WriteString("/.*")
			i += 2
		case strings.HasPrefix(g[i:], "**"):
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case c == '[':
			end := strings.IndexByte(g[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := g[i+1 : i+1+end]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(class, `\`, `\\`) + "]")
			i += end + 1
		case c == '\\' && i+1 < len(g):
			i++
			b.WriteString(regexp.QuoteMeta(string(g[i])))
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}
