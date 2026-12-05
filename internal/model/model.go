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
	Purpose        string `json:"purpose,omitempty"`
	KeySize        int    `json:"keySize,omitempty"`
	Level          Level  `json:"level"`
	Confidence     string `json:"confidence,omitempty"`
	Description    string `json:"description,omitempty"`
	CNSA2          string `json:"cnsa2,omitempty"`
	Fix            string `json:"fix,omitempty"`
	FixDocURL      string `json:"fixDocUrl,omitempty"`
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
	// Profile and Grade are set by the grader (internal/grade)
	Profile   string    `json:"profile,omitempty"`
	Grade     string    `json:"grade,omitempty"`
	NextSteps []string  `json:"nextSteps,omitempty"`
	Findings  []Finding `json:"findings"`
	// Endpoints holds what each probed server offers (versions, groups, certificates, SSH algorithms)
	Endpoints []any `json:"endpoints,omitempty"`
	// BaselineFile is the baseline the findings were compared with, NewFindings how many it does not list
	BaselineFile string `json:"baselineFile,omitempty"`
	NewFindings  int    `json:"newFindings,omitempty"`
}

// Waits is true for a quantum-vulnerable finding that nobody can fix yet. Only critical findings
// can wait: anything weak today can always be fixed.
func (f Finding) Waits() bool {
	return f.WaitingOn != "" && f.Level == LevelCritical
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
