// Package baseline records the findings a project has today, so CI can fail only on new ones.
//
// A finding is known by its rule, its file and what it found (the line of code with spacing
// ignored, else the algorithm, key size and package), not by its line number: findings stay
// known when code above them moves. Several equal findings in one file are told apart by order.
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
		b.Findings = append(b.Findings, Entry{Fingerprint: fp, RuleID: f.RuleID, Path: place(f)})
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
func Load(path string) (map[string]bool, error) {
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
	known := make(map[string]bool, len(b.Findings))
	for _, e := range b.Findings {
		known[e.Fingerprint] = true
	}
	return known, nil
}

// Mark sets Baseline on the findings the baseline knows and returns how many are new.
func Mark(fs []model.Finding, known map[string]bool) (newCount int) {
	for i, fp := range Fingerprints(fs) {
		fs[i].Baseline = known[fp]
		f := fs[i]
		if !f.Baseline && !f.Suppressed && f.Level != model.LevelOK && f.Level != model.LevelInfo {
			newCount++
		}
	}
	return newCount
}
