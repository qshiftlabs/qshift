// Package model holds the types shared by scanners, the grader and reporters.
package model

import (
	"fmt"
	"strings"
	"time"
)

// Level is the severity of a finding.
type Level string

const (
	LevelCritical Level = "critical"
	LevelHigh     Level = "high"
	LevelMedium   Level = "medium"
	LevelInfo     Level = "info"
	LevelOK       Level = "ok"
)

// Levels lists all levels from most to least severe.
var Levels = []Level{LevelCritical, LevelHigh, LevelMedium, LevelInfo, LevelOK}

// Rank orders levels: higher is more severe.
func (l Level) Rank() int {
	switch l {
	case LevelCritical:
		return 4
	case LevelHigh:
		return 3
	case LevelMedium:
		return 2
	case LevelInfo:
		return 1
	default:
		return 0
	}
}

// ParseLevel accepts the level names used in rule files and CLI flags.
func ParseLevel(s string) (Level, error) {
	for _, l := range Levels {
		if string(l) == s {
			return l, nil
		}
	}
	return "", fmt.Errorf("unknown level %q (want critical, high, medium, info or ok)", s)
}

// Finding kinds.
const (
	KindSource      = "source"
	KindDependency  = "dependency"
	KindCertificate = "certificate"
	KindConfig      = "config"
	KindEndpoint    = "endpoint"
)

// Location is a file position or a network endpoint.
type Location struct {
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

func (l Location) String() string {
	if l.Endpoint != "" {
		return l.Endpoint
	}
	if l.Line > 0 && l.Column > 0 {
		return fmt.Sprintf("%s:%d:%d", l.Path, l.Line, l.Column)
	}
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.Path, l.Line)
	}
	return l.Path
}

// Finding is one use of cryptography found by a scanner.
type Finding struct {
	RuleID    string   `json:"ruleId"`
	Kind      string   `json:"kind"`
	Location  Location `json:"location"`
	Algorithm string   `json:"algorithm"`
	Primitive string   `json:"primitive,omitempty"`
	// Purpose is key exchange, signature or both, for public-key uses (PurposeOf)
	Purpose     string `json:"purpose,omitempty"`
	KeySize     int    `json:"keySize,omitempty"`
	Level       Level  `json:"level"`
	Confidence  string `json:"confidence,omitempty"`
	Description string `json:"description,omitempty"`
	CNSA2       string `json:"cnsa2,omitempty"`
	Fix         string `json:"fix,omitempty"`
	FixDocURL   string `json:"fixDocUrl,omitempty"`
	// Via names the library or toolchain default that picks the algorithm when the code only selects the
	// component ("go-libp2p Noise", "Go crypto/tls default"); empty when the code names the algorithm itself
	Via string `json:"via,omitempty"`
	// Function names the function a source finding is written in, read from the lines around it (in Go
	// also a package-level list or map of algorithms); empty outside one or when the language is not followed
	Function       string `json:"function,omitempty"`
	Snippet        string `json:"snippet,omitempty"`
	Suppressed     bool   `json:"suppressed,omitempty"`
	SuppressReason string `json:"suppressReason,omitempty"`
	// SuppressedBy names the config file of a suppression; empty for an inline suppression comment
	SuppressedBy string `json:"suppressedBy,omitempty"`
	// WaitingOn names who must act first when no fix exists yet, as in "public certificate authorities
	// and browsers"; a critical finding with it set is listed but does not lower the grade
	WaitingOn string `json:"waitingOn,omitempty"`
	// Baseline is true when the baseline file (--baseline) already lists the finding: it still counts
	// for the grade, but not for --fail-on
	Baseline bool `json:"baseline,omitempty"`
	// LevelSetBy names the config file that changed the level; OriginalLevel is the level before
	LevelSetBy    string `json:"levelSetBy,omitempty"`
	OriginalLevel Level  `json:"originalLevel,omitempty"`
	// Cert is set on certificate findings
	Cert *CertInfo `json:"certificate,omitempty"`
	// Package is set on dependency findings
	Package *PackageInfo `json:"package,omitempty"`
	// Usage says for a dependency whether source code imports it: imported, not-imported, or empty when unknown
	Usage string `json:"usage,omitempty"`
}

// PackageInfo is one dependency named in a manifest or lock file.
type PackageInfo struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	// Version is the exact version, or the range as written when Exact is false
	Version string `json:"version,omitempty"`
	Exact   bool   `json:"exact,omitempty"`
	PURL    string `json:"purl,omitempty"`
	// Via is the direct dependency that brings the package in, when the project does not name it itself
	Via string `json:"via,omitempty"`
}

// CertInfo is a short description of one X.509 certificate.
type CertInfo struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	KeyAlg      string    `json:"keyAlgorithm"`
	KeyBits     int       `json:"keyBits,omitempty"`
	SigAlg      string    `json:"signatureAlgorithm"`
	SelfSigned  bool      `json:"selfSigned"`
	IsCA        bool      `json:"isCA"`
	Fingerprint string    `json:"sha256"`
}

// ScanResult is the full output of one scan.
type ScanResult struct {
	Tool         string    `json:"tool"`
	Version      string    `json:"version"`
	Root         string    `json:"root"`
	StartedAt    time.Time `json:"startedAt"`
	FinishedAt   time.Time `json:"finishedAt"`
	FilesScanned int       `json:"filesScanned"`
	RulesLoaded  int       `json:"rulesLoaded"`
	// Languages are the languages of the source files scanned, sorted
	Languages []string `json:"languages,omitempty"`
	// Excluded lists the ignore patterns of the config file, so a reader sees what was left out on purpose
	Excluded []string `json:"excluded,omitempty"`
	// Warnings are things the reader should know: files that could not be read, nothing scanned
	Warnings []string `json:"warnings,omitempty"`
	// Coverage says what a folder scan did not look at, so a clean result is not read as "no cryptography"
	Coverage *Coverage `json:"coverage,omitempty"`
	// Profile and Grade are set by the grader (internal/grade)
	Profile   string    `json:"profile,omitempty"`
	Grade     string    `json:"grade,omitempty"`
	NextSteps []string  `json:"nextSteps,omitempty"`
	Findings  []Finding `json:"findings"`
	// Inventory is cryptography that is fine to keep (AES, SHA-2, TLS 1.3...): the CBOM lists it, no
	// other output shows it, and it is never graded
	Inventory []Finding `json:"-"`
	// Listed is the inventory in the JSON result, without code lines (--inventory), for the website's CBOM
	Listed []InventoryItem `json:"inventory,omitempty"`
	// Endpoints holds what each probed server offers (versions, groups, certificates, SSH algorithms)
	Endpoints []any `json:"endpoints,omitempty"`
	// BaselineFile is the baseline the findings were compared with, NewFindings how many it does not list
	BaselineFile string `json:"baselineFile,omitempty"`
	NewFindings  int    `json:"newFindings,omitempty"`
}

// InventoryItem is one use of cryptography that is fine to keep, as the JSON result lists it
type InventoryItem struct {
	RuleID    string   `json:"ruleId"`
	Algorithm string   `json:"algorithm"`
	Primitive string   `json:"primitive,omitempty"`
	KeySize   int      `json:"keySize,omitempty"`
	Location  Location `json:"location"`
	// Suites are the cipher suites a TLS suite list names
	Suites []string `json:"suites,omitempty"`
}

// Coverage counts the files a folder scan found and what it left out.
type Coverage struct {
	// FilesFound are the files below the root after .gitignore and the config ignores, FilesAnalyzed those read by a scan
	FilesFound    int `json:"filesFound"`
	FilesAnalyzed int `json:"filesAnalyzed"`
	// NotAnalyzed are code files in languages that have no rules yet, most files first
	NotAnalyzed []CoverageCount `json:"notAnalyzed,omitempty"`
	// NotRead counts files and folders that could not be read or were too large (named in Warnings)
	NotRead int `json:"notRead,omitempty"`
	// SkippedFolders are folders left out by the default ignores (tests, vendor, node_modules...), by name
	SkippedFolders []CoverageCount `json:"skippedFolders,omitempty"`
	// TestFiles are test files left out of the scan (--tests scans them without grading them)
	TestFiles int `json:"testFiles,omitempty"`
	// GeneratedFiles are minified and generated source files (.min.js, .pb.go), which are never scanned
	GeneratedFiles int `json:"generatedFiles,omitempty"`
	// Partial is true when code was found that no rule could read, or files could not be read
	Partial bool `json:"partial"`
}

// CoverageCount is a language or folder name and how many files or folders it has.
type CoverageCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Lines describes the coverage in plain words, one line per part, for the text, Markdown and HTML reports.
func (c *Coverage) Lines() []string {
	if c == nil {
		return nil
	}
	out := []string{fmt.Sprintf("%d of %d files analyzed", c.FilesAnalyzed, c.FilesFound)}
	if len(c.NotAnalyzed) > 0 {
		n := 0
		for _, x := range c.NotAnalyzed {
			n += x.Count
		}
		out = append(out, fmt.Sprintf("%d code %s not analyzed, no rules for the language yet: %s", n, plural(n, "file", "files"), countList(c.NotAnalyzed, "")))
	}
	if c.NotRead > 0 {
		out = append(out, fmt.Sprintf("not read: %d %s (see the warnings)", c.NotRead, plural(c.NotRead, "file or folder", "files or folders")))
	}
	if len(c.SkippedFolders) > 0 || c.TestFiles > 0 {
		var parts []string
		if len(c.SkippedFolders) > 0 {
			parts = append(parts, "folders "+countList(c.SkippedFolders, "/"))
		}
		if c.TestFiles > 0 {
			parts = append(parts, fmt.Sprintf("%d test %s", c.TestFiles, plural(c.TestFiles, "file", "files")))
		}
		out = append(out, "left out on purpose: "+strings.Join(parts, ", ")+" (--tests or --no-default-ignores to include)")
	}
	if c.GeneratedFiles > 0 {
		out = append(out, fmt.Sprintf("not scanned: %d minified or generated %s (such as .min.js, .pb.go)", c.GeneratedFiles, plural(c.GeneratedFiles, "file", "files")))
	}
	return out
}

// countList writes "Perl (40), Haskell (3)" with at most 8 names, the rest as "and N more"
func countList(cs []CoverageCount, suffix string) string {
	const shown = 8
	var parts []string
	for i, x := range cs {
		if i == shown {
			parts = append(parts, fmt.Sprintf("and %d more", len(cs)-shown))
			break
		}
		if x.Count > 1 {
			parts = append(parts, fmt.Sprintf("%s%s (%d)", x.Name, suffix, x.Count))
		} else {
			parts = append(parts, x.Name+suffix)
		}
	}
	return strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Waits is true for a quantum-vulnerable finding that nobody can fix yet. Only critical findings
// can wait: anything weak today can always be fixed.
func (f Finding) Waits() bool {
	return f.WaitingOn != "" && f.Level == LevelCritical
}

// ReportLevel is the level a finding is reported at in code scanning and merge request reports: a
// finding nobody can fix yet is only a note.
func (f Finding) ReportLevel() Level {
	if f.Waits() {
		return LevelInfo
	}
	return f.Level
}

// MinClassicKeyBits is the smallest RSA, DSA or DH key that is not weak today.
const MinClassicKeyBits = 2048

// WeakKeySize reports an RSA, DSA or DH key under MinClassicKeyBits: weak today, not only quantum-vulnerable.
func WeakKeySize(alg string, bits int) bool {
	a := strings.ToUpper(alg)
	return bits > 0 && bits < MinClassicKeyBits && (strings.HasPrefix(a, "RSA") || strings.HasPrefix(a, "DSA") || strings.HasPrefix(a, "DH"))
}

// Active returns findings that are not suppressed.
func (r *ScanResult) Active() []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if !f.Suppressed {
			out = append(out, f)
		}
	}
	return out
}

// Counts returns the number of active findings per level, without the ones that wait (see Waiting).
func (r *ScanResult) Counts() map[Level]int {
	c := map[Level]int{}
	for _, f := range r.Active() {
		if !f.Waits() {
			c[f.Level]++
		}
	}
	return c
}

// Waiting is the number of active findings that wait on others (Finding.Waits).
func (r *ScanResult) Waiting() int {
	n := 0
	for _, f := range r.Active() {
		if f.Waits() {
			n++
		}
	}
	return n
}

// PurposeSplit splits the quantum-vulnerable findings three ways: certainly key exchange or encryption,
// RSA, ECC or DH uses that could be key exchange or a signature (InTransit counts them as transit, the safe
// side), and signatures. keyExchange + either are the findings InTransit puts first.
func (r *ScanResult) PurposeSplit() (keyExchange, either, signatures int) {
	for _, f := range r.Active() {
		if f.Level != LevelCritical || f.Waits() {
			continue
		}
		switch {
		case !f.InTransit():
			signatures++
		case PurposeOf(f.Primitive) == PurposeEither:
			either++
		default:
			keyExchange++
		}
	}
	return keyExchange, either, signatures
}
