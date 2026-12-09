// Package config reads .qshift.yml: ignored paths, suppressions, level overrides and scan defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"

	"go.yaml.in/yaml/v3"

	"github.com/qshiftlabs/qshift/internal/grade"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/scan/source"
	"github.com/qshiftlabs/qshift/internal/until"
)

// Names are the file names looked up in the scanned folder, in order.
var Names = []string{".qshift.yml", ".qshift.yaml"}

// Config is the content of .qshift.yml.
type Config struct {
	// Profile is cnsa2, nist or eu; the --profile flag wins
	Profile string `yaml:"profile"`
	// FailOn is critical, high or medium; the --fail-on flag wins
	FailOn string `yaml:"fail-on"`
	// DefaultIgnores false also scans test, vendor and similar folders
	DefaultIgnores *bool `yaml:"default-ignores"`
	// Tests true also scans test and example code; its findings are shown but not graded; the --tests flag wins
	Tests *bool `yaml:"tests"`
	// Snippets false leaves the source lines out of every output; the --no-snippets flag wins
	Snippets *bool `yaml:"snippets"`
	// Gitignore false also scans what .gitignore files exclude; the --no-gitignore flag wins
	Gitignore *bool `yaml:"gitignore"`
	// Rules is a folder of extra rule files, relative to the config file
	Rules string `yaml:"rules"`
	// Baseline is a baseline file (qshift scan --write-baseline), relative to the config file; --baseline wins
	Baseline string `yaml:"baseline"`
	// Ignore lists paths that are not scanned at all
	Ignore []string `yaml:"ignore"`
	// Suppress keeps findings in the report, marked as suppressed with the reason
	Suppress []Entry `yaml:"suppress"`
	// Levels sets another level for matching findings, with the reason
	Levels []Entry `yaml:"levels"`

	// Path is the file the config was read from
	Path string `yaml:"-"`

	ignore []*ignorePattern
}

// ignorePattern is one ignore entry: "!" takes a path back in, a trailing "/" matches folders only
type ignorePattern struct {
	raw, pattern    string
	negate, dirOnly bool
	//the folder walk matches paths from several goroutines
	used atomic.Int64
}

// Entry selects findings by rule id and path (both globs) and gives the reason.
type Entry struct {
	Rule   string `yaml:"rule"`
	Path   string `yaml:"path"`
	Level  string `yaml:"level"`
	Reason string `yaml:"reason"`
	// Until is the last day a suppress entry holds (YYYY-MM-DD); after it the findings count again
	Until string `yaml:"until"`

	level model.Level
	used  int
}

// Find returns the config file in dir, "" when there is none.
func Find(dir string) string {
	for _, n := range Names {
		p := filepath.Join(dir, n)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// Load reads and checks a config file.
func Load(p string) (*Config, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	c.Path = p
	if c.Rules != "" && !filepath.IsAbs(c.Rules) {
		c.Rules = filepath.Join(filepath.Dir(p), filepath.FromSlash(c.Rules))
	}
	return c, nil
}

// Parse reads a config from YAML; unknown keys are an error so a typo does not silently weaken a scan.
func Parse(b []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if c.FailOn != "" {
		lvl, err := model.ParseLevel(c.FailOn)
		if err != nil {
			return nil, fmt.Errorf("fail-on: %w", err)
		}
		if lvl.Rank() < model.LevelMedium.Rank() {
			return nil, fmt.Errorf("fail-on: %s would fail every scan, use critical, high or medium", lvl)
		}
	}
	if c.Profile != "" {
		if _, err := grade.ParseProfile(c.Profile); err != nil {
			return nil, fmt.Errorf("profile: %w", err)
		}
	}
	for i, p := range c.Ignore {
		pat := strings.TrimPrefix(strings.TrimSpace(p), "!")
		if err := checkGlob(pat); err != nil {
			return nil, fmt.Errorf("ignore %d: %w", i+1, err)
		}
		ip := &ignorePattern{raw: p, pattern: cleanPattern(pat), negate: strings.HasPrefix(strings.TrimSpace(p), "!")}
		ip.dirOnly = strings.HasSuffix(strings.TrimSpace(filepath.ToSlash(pat)), "/")
		c.ignore = append(c.ignore, ip)
		c.Ignore[i] = strings.TrimSpace(p)
	}
	for i := range c.Suppress {
		e := &c.Suppress[i]
		if err := e.check("suppress", i, false); err != nil {
			return nil, err
		}
	}
	for i := range c.Levels {
		e := &c.Levels[i]
		if err := e.check("levels", i, true); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (e *Entry) check(section string, i int, wantLevel bool) error {
	where := fmt.Sprintf("%s %d", section, i+1)
	if e.Rule == "" {
		return fmt.Errorf("%s: rule is required (a rule id or a glob such as py-*)", where)
	}
	if strings.TrimSpace(e.Reason) == "" {
		return fmt.Errorf("%s (%s): reason is required, it is shown in the report", where, e.Rule)
	}
	if err := checkGlob(e.Rule); err != nil {
		return fmt.Errorf("%s: rule: %w", where, err)
	}
	if e.Path != "" {
		if err := checkGlob(e.Path); err != nil {
			return fmt.Errorf("%s: path: %w", where, err)
		}
		e.Path = cleanPattern(e.Path)
	}
	if e.Until != "" {
		if wantLevel {
			return fmt.Errorf("%s (%s): until belongs under suppress, not levels", where, e.Rule)
		}
		if err := until.Check(e.Until); err != nil {
			return fmt.Errorf("%s (%s): %w", where, e.Rule, err)
		}
	}
	switch {
	case wantLevel:
		lvl, err := model.ParseLevel(e.Level)
		if err != nil {
			return fmt.Errorf("%s (%s): %w", where, e.Rule, err)
		}
		e.level = lvl
	case e.Level != "":
		return fmt.Errorf("%s (%s): level belongs under levels, not suppress", where, e.Rule)
	}
	return nil
}

func (e *Entry) matches(f model.Finding) bool {
	if ok, _ := path.Match(e.Rule, f.RuleID); !ok {
		return false
	}
	if e.Path == "" {
		return true
	}
	if f.Location.Path == "" {
		return false
	}
	return MatchPath(e.Path, f.Location.Path)
}

// Excluded reports whether a file (slash path relative to the scanned folder) is ignored. As in
// .gitignore the last matching entry wins, so "!" entries take paths back in.
func (c *Config) Excluded(rel string) bool {
	return c.ExcludedPath(rel, false)
}

// ExcludedPath is Excluded for a file or, with dir set, a folder.
func (c *Config) ExcludedPath(rel string, dir bool) bool {
	if c == nil {
		return false
	}
	out := false
	for _, p := range c.ignore {
		if matchPath(p.pattern, rel, p.dirOnly && !dir) {
			p.used.Add(1)
			out = !p.negate
		}
	}
	return out
}

// Apply marks suppressed findings and sets overridden levels. It returns one warning per entry
// that matched nothing, so stale entries show up.
func (c *Config) Apply(fs []model.Finding) ([]model.Finding, []string) {
	if c == nil {
		return fs, nil
	}
	name := filepath.Base(c.Path)
	if name == "." || name == "" {
		name = Names[0]
	}
	for i := range fs {
		f := &fs[i]
		for j := range c.Levels {
			e := &c.Levels[j]
			if e.matches(*f) {
				e.used++
				if f.Level != e.level {
					f.Description = strings.TrimSpace(f.Description + fmt.Sprintf(" (level %s set by %s, was %s: %s)", e.level, name, f.Level, e.Reason))
					if f.OriginalLevel == "" {
						f.OriginalLevel = f.Level
					}
					f.Level, f.LevelSetBy = e.level, name
				}
				break
			}
		}
		for j := range c.Suppress {
			e := &c.Suppress[j]
			if until.Expired(e.Until) {
				continue
			}
			if e.matches(*f) {
				//an entry that only meets inline suppressed findings is still in use, the comment just wins
				e.used++
				if !f.Suppressed {
					reason := e.Reason
					if e.Until != "" {
						reason += " (until " + e.Until + ")"
					}
					f.Suppressed, f.SuppressReason, f.SuppressedBy = true, reason, name
				}
				break
			}
		}
	}
	var warn []string
	for i, e := range c.Levels {
		if e.used == 0 {
			warn = append(warn, fmt.Sprintf("%s: levels %d (rule %s%s) matched no finding", name, i+1, e.Rule, pathNote(e.Path)))
		}
	}
	for i, e := range c.Suppress {
		if until.Expired(e.Until) {
			warn = append(warn, fmt.Sprintf("%s: suppress %d (rule %s%s) expired on %s: its findings count again", name, i+1, e.Rule, pathNote(e.Path), e.Until))
			continue
		}
		if e.used == 0 {
			warn = append(warn, fmt.Sprintf("%s: suppress %d (rule %s%s) matched no finding", name, i+1, e.Rule, pathNote(e.Path)))
		}
	}
	defaults := map[string]bool{}
	for _, d := range source.DefaultIgnoreDirs {
		defaults[d] = true
	}
	for i, p := range c.ignore {
		//folders skipped by default never reach the config, so an entry naming one is not stale
		if p.used.Load() == 0 && !defaults[strings.ToLower(strings.TrimLeft(p.pattern, "/"))] {
			warn = append(warn, fmt.Sprintf("%s: ignore %d (%s) matched no path", name, i+1, p.raw))
		}
	}
	return fs, warn
}

func pathNote(p string) string {
	if p == "" {
		return ""
	}
	return ", path " + p
}

func cleanPattern(p string) string {
	p = strings.TrimSpace(filepath.ToSlash(p))
	p = strings.TrimPrefix(p, "./")
	return strings.TrimSuffix(p, "/")
}

func checkGlob(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("empty pattern")
	}
	for _, seg := range strings.Split(cleanPattern(p), "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("bad pattern %q", p)
		}
	}
	return nil
}

// MatchPath matches a slash path against a pattern as .gitignore does:
// "**" spans any number of folders, a pattern without "/" matches a name at any depth, a leading "/"
// anchors it to the scanned folder, and a pattern that matches a folder also matches everything below it.
func MatchPath(pattern, rel string) bool {
	return matchPath(pattern, rel, false)
}

// matchPath with parentsOnly matches only the parent folders of rel, for patterns that name folders
func matchPath(pattern, rel string, parentsOnly bool) bool {
	pattern = cleanPattern(pattern)
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if strings.HasPrefix(pattern, "/") {
		pattern = strings.TrimLeft(pattern, "/")
	} else if !strings.Contains(pattern, "/") {
		pattern = "**/" + pattern
	}
	ps := strings.Split(pattern, "/")
	rs := strings.Split(rel, "/")
	//the path itself, or one of its parent folders
	n := len(rs)
	if parentsOnly {
		n--
	}
	for ; n >= 1; n-- {
		if matchSegs(ps, rs[:n]) {
			return true
		}
	}
	return false
}

func matchSegs(ps, rs []string) bool {
	if len(ps) == 0 {
		return len(rs) == 0
	}
	if ps[0] == "**" {
		for i := 0; i <= len(rs); i++ {
			if matchSegs(ps[1:], rs[i:]) {
				return true
			}
		}
		return false
	}
	if len(rs) == 0 {
		return false
	}
	if ok, _ := path.Match(ps[0], rs[0]); !ok {
		return false
	}
	return matchSegs(ps[1:], rs[1:])
}
