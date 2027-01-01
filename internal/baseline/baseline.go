// Package baseline records the findings a project has today, so CI can fail only on new ones.
//
// A finding is known by its rule, its file and what it found (the line of code with spacing
// ignored, else the algorithm, key size and package), not by its line number: findings stay
// known when code above them moves. Several equal findings in one file are told apart by order. One that got
// worse since (a 2048 bit key that is 1024 bits now) is new.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// Version of the file format.
const Version = 1

// Entry is one known finding; rule and path are there for people reading a diff of the file.
type Entry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId"`
	Path        string `json:"path"`
	// Level and KeySize are what it was then; files of older versions have none
	Level   model.Level `json:"level,omitempty"`
	KeySize int         `json:"keySize,omitempty"`
}

// File is a baseline as stored on disk.
type File struct {
	Tool      string    `json:"tool"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
	Findings  []Entry   `json:"findings"`
}

func content(f model.Finding) string {
	if s := strings.Join(strings.Fields(f.Snippet), " "); s != "" {
		return s
	}
	c := fmt.Sprintf("%s|%d", f.Algorithm, f.KeySize)
	if f.Package != nil {
		c += "|" + f.Package.Ecosystem + "|" + f.Package.Name + "|" + f.Package.Version
	}
	return c
}

func place(f model.Finding) string {
	if f.Location.Path != "" {
		return f.Location.Path
	}
	return f.Location.Endpoint
}

// Fingerprints returns one fingerprint per finding, in the same order.
func Fingerprints(fs []model.Finding) []string {
	out := make([]string, len(fs))
	seen := map[string]int{}
	for i, f := range fs {
		key := f.RuleID + "\x00" + place(f) + "\x00" + content(f)
		n := seen[key]
		seen[key] = n + 1
		h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", key, n)))
		out[i] = hex.EncodeToString(h[:12])
	}
	return out
}

// Build makes a baseline of the findings that count: not suppressed and not ok or info.
func Build(fs []model.Finding, now time.Time) File {
	b := File{Tool: "qshift", Version: Version, CreatedAt: now.UTC(), Findings: []Entry{}}
	for i, fp := range Fingerprints(fs) {
		f := fs[i]
		if f.Suppressed || f.Level == model.LevelOK || f.Level == model.LevelInfo {
			continue
		}
		b.Findings = append(b.Findings, EntryOf(f, fp))
	}
	sort.Slice(b.Findings, func(i, j int) bool {
		x, y := b.Findings[i], b.Findings[j]
		if x.Path != y.Path {
			return x.Path < y.Path
		}
		if x.RuleID != y.RuleID {
			return x.RuleID < y.RuleID
		}
		return x.Fingerprint < y.Fingerprint
	})
	return b
}

// Write stores a baseline of the findings.
func Write(path string, fs []model.Finding, now time.Time) (int, error) {
	b := Build(fs, now)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return 0, err
	}
	return len(b.Findings), os.WriteFile(path, append(data, '\n'), 0o644)
}

// Load reads a baseline file.
func Load(path string) (map[string]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var b File
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	if b.Tool != "qshift" || b.Version != Version {
		return nil, fmt.Errorf("baseline %s: not a qshift baseline (version %d)", path, Version)
	}
	known := make(map[string]Entry, len(b.Findings))
	for _, e := range b.Findings {
		known[e.Fingerprint] = e
	}
	return known, nil
}

// concern orders levels by what they do to the grade: weak today counts more than quantum-vulnerable
var concern = map[model.Level]int{model.LevelHigh: 3, model.LevelCritical: 2, model.LevelMedium: 1}

// worse is another level, or a smaller key, than the finding had
func worse(was Entry, f model.Finding) bool {
	return was.Level != "" && concern[f.Level] > concern[was.Level] || was.KeySize > 0 && f.KeySize > 0 && f.KeySize < was.KeySize
}

// Worse tells for each finding whether it is known but worse than it was. Findings that look the same share their
// fingerprints by order, so when one goes the others move up: a finding counts as worse only when there are more as bad
// as it, of its rule in its file, than there were.
func Worse(fs []model.Finding, fps []string, known map[string]Entry) []bool {
	type group struct{ rule, place string }
	was, is := map[group][]Entry{}, map[group][]Entry{}
	for _, e := range known {
		g := group{e.RuleID, e.Path}
		was[g] = append(was[g], e)
	}
	for _, f := range fs {
		e := EntryOf(f, "")
		g := group{e.RuleID, e.Path}
		is[g] = append(is[g], e)
	}
	asBad := func(list []Entry, f model.Finding) (n int) {
		for _, e := range list {
			if concern[e.Level] >= concern[f.Level] && (f.KeySize == 0 || e.KeySize > 0 && e.KeySize <= f.KeySize) {
				n++
			}
		}
		return n
	}
	out := make([]bool, len(fs))
	for i, f := range fs {
		e, ok := known[fps[i]]
		if !ok || !worse(e, f) {
			continue
		}
		g := group{f.RuleID, place(f)}
		out[i] = asBad(is[g], f) > asBad(was[g], f)
	}
	return out
}

// EntryOf is the baseline entry of a finding
func EntryOf(f model.Finding, fp string) Entry {
	return Entry{Fingerprint: fp, RuleID: f.RuleID, Path: place(f), Level: f.Level, KeySize: f.KeySize}
}

// Mark sets Baseline on the findings the baseline knows and returns how many are new.
func Mark(fs []model.Finding, known map[string]Entry) (newCount int) {
	fps := Fingerprints(fs)
	bad := Worse(fs, fps, known)
	for i, fp := range fps {
		_, ok := known[fp]
		fs[i].Baseline = ok && !bad[i]
		f := fs[i]
		if !f.Baseline && !f.Suppressed && f.Level != model.LevelOK && f.Level != model.LevelInfo {
			newCount++
		}
	}
	return newCount
}
