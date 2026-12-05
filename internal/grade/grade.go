// Package grade applies a compliance profile to findings and computes the overall A+ to F grade.
//
// The website repeats these rules in web/src/lib/grade.ts; testdata/grade/cases.json is run by
// the tests of both, so a change here needs the same change there.
package grade

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

// Profiles.
const (
	// ProfileCNSA2 follows NSA CNSA 2.0: ML-KEM-1024 and ML-DSA-87 only
	ProfileCNSA2 = "cnsa2"
	// ProfileNIST follows NIST IR 8547: any standardized ML-KEM, ML-DSA or SLH-DSA parameter set is fine
	ProfileNIST = "nist"
	// ProfileEU follows the ECCG Agreed Cryptographic Mechanisms 3.0: ML-KEM-768/1024 (hybrid),
	// ML-DSA-65/87, SLH-DSA, LMS/XMSS, FrodoKEM-976/1344
	ProfileEU = "eu"
)

// Profiles lists the accepted profile names, default first.
var Profiles = []string{ProfileCNSA2, ProfileNIST, ProfileEU}

// MaxMediumForA is how many medium findings an A still allows.
const MaxMediumForA = 3

// ParseProfile checks a profile name; empty means cnsa2.
func ParseProfile(s string) (string, error) {
	if s == "" {
		return ProfileCNSA2, nil
	}
	for _, p := range Profiles {
		if s == p {
			return p, nil
		}
	}
	return "", fmt.Errorf("unknown profile %q (want cnsa2, nist or eu)", s)
}

// Algorithms NIST has standardized (FIPS 203, 204, 205) and the hybrid groups built on ML-KEM.
var nistPQ = regexp.MustCompile(`^(ml-?kem|ml-?dsa|slh-?dsa|x25519mlkem|secp256r1mlkem|secp384r1mlkem|mlkem\d+x25519|mlkem\d+nistp)`)

var algSplit = regexp.MustCompile(`\s*(?:,|/| or )\s*`)

// The post-quantum mechanisms ECCG ACM 3.0 recommends, with its parameter sets (Notes 53, 56, 57, 63, 64)
// and its TLS 1.3 hybrid groups; ML-KEM-512 and ML-DSA-44 are not among them.
var euPQ = regexp.MustCompile(`^(ml-?kem-?(768|1024)\b|ml-?dsa-?(65|87)\b|slh-?dsa|lms\b|hss\b|xmss|e?frodo-?kem-?(976|1344)\b|(x25519|secp256r1)mlkem768\b|secp384r1mlkem1024\b|mlkem(768|1024)(x25519|nistp))`)

// NISTApproved reports whether every algorithm named in alg is a NIST standardized post-quantum one.
// Bare numbers continue the name before them, as in "ML-KEM-512/768".
func NISTApproved(alg string) bool {
	return approved(nistPQ, alg)
}

// EUAgreed reports whether every algorithm named in alg is a post-quantum mechanism ECCG ACM 3.0 recommends.
func EUAgreed(alg string) bool {
	return approved(euPQ, alg)
}

func approved(re *regexp.Regexp, alg string) bool {
	parts := algSplit.Split(strings.ToLower(strings.TrimSpace(alg)), -1)
	prev := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		if strings.Trim(p, "0123456789") == "" {
			if prev == "" {
				return false
			}
			p = strings.TrimRight(prev, "0123456789") + p
		}
		if !re.MatchString(p) {
			return false
		}
		prev = p
	}
	return prev != ""
}

// Level is the level of a finding under a profile.
func Level(profile string, f model.Finding) model.Level {
	if f.Level != model.LevelMedium {
		return f.Level
	}
	if profile == ProfileNIST && NISTApproved(f.Algorithm) || profile == ProfileEU && EUAgreed(f.Algorithm) {
		return model.LevelOK
	}
	return f.Level
}

// Apply returns the findings with levels set for the profile.
func Apply(profile string, fs []model.Finding) []model.Finding {
	out := make([]model.Finding, len(fs))
	for i, f := range fs {
		f.Level = Level(profile, f)
		out[i] = f
	}
	return out
}

// Counts are active (not suppressed) findings per level.
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Info     int `json:"info"`
	OK       int `json:"ok"`
	// EndpointHigh counts high findings on live servers, which make the grade F
	EndpointHigh int `json:"endpointHigh"`
	// Waiting counts quantum-vulnerable findings nobody can fix yet (model.Finding.Waits); they are
	// not in Critical and do not lower the grade
	Waiting int `json:"waiting"`
}

// Count tallies findings whose levels are already set for the profile.
func Count(fs []model.Finding) Counts {
	var c Counts
	for _, f := range fs {
		if f.Suppressed {
			continue
		}
		if f.Waits() {
			c.Waiting++
			continue
		}
		switch f.Level {
		case model.LevelCritical:
			c.Critical++
		case model.LevelHigh:
			c.High++
			if f.Location.Endpoint != "" {
				c.EndpointHigh++
			}
		case model.LevelMedium:
			c.Medium++
		case model.LevelInfo:
			c.Info++
		case model.LevelOK:
			c.OK++
		}
	}
	return c
}

// Of grades counts: F high findings on live servers, D any high, C any critical, B too many medium,
// A a few medium, A+ none: everything that can be fixed is at the strength of the profile.
func Of(c Counts) string {
	switch {
	case c.EndpointHigh > 0:
		return "F"
	case c.High > 0:
		return "D"
	case c.Critical > 0:
		return "C"
	case c.Medium > MaxMediumForA:
		return "B"
	case c.Medium > 0:
		return "A"
	}
	return "A+"
}

// Summary is the grade of one scan.
type Summary struct {
	Grade   string   `json:"grade"`
	Profile string   `json:"profile"`
	Counts  Counts   `json:"counts"`
	Next    []string `json:"next,omitempty"`
}

// Summarize grades findings whose levels are already set for the profile.
func Summarize(profile string, fs []model.Finding) Summary {
	c := Count(fs)
	return Summary{Grade: Of(c), Profile: profile, Counts: c, Next: NextSteps(profile, c)}
}

// NextSteps lists what lifts the grade, one step per line, in the order to do them.
func NextSteps(profile string, c Counts) []string {
	var out []string
	if c.EndpointHigh > 0 {
		x := c
		x.High -= c.EndpointHigh
		x.EndpointHigh = 0
		out = append(out, fmt.Sprintf("Fix %d weak %s on live servers (old TLS, SHA-1 certificates, weak SSH settings) to reach %s.", c.EndpointHigh, plural(c.EndpointHigh, "setting", "settings"), Of(x)))
		c = x
	}
	if c.High > 0 {
		x := c
		x.High = 0
		out = append(out, fmt.Sprintf("Fix %d weak %s (MD5, SHA-1, DES, old TLS, keys under 2048 bits) to reach %s.", c.High, plural(c.High, "finding", "findings"), Of(x)))
		c = x
	}
	if c.Critical > 0 {
		x := c
		x.Critical = 0
		out = append(out, fmt.Sprintf("Replace %d quantum-vulnerable %s of RSA, ECC or Diffie-Hellman to reach %s.", c.Critical, plural(c.Critical, "use", "uses"), Of(x)))
		c = x
	}
	if c.Medium > 0 {
		target := "CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384)"
		switch profile {
		case ProfileNIST:
			target = "NIST standardized post-quantum algorithms"
		case ProfileEU:
			target = "the post-quantum mechanisms of the ECCG ACM (ML-KEM-768 or -1024 in a hybrid, ML-DSA-65 or -87, SLH-DSA)"
		}
		last := ""
		if c.Medium > MaxMediumForA {
			n := c.Medium - MaxMediumForA
			out = append(out, fmt.Sprintf("Move %d more %s to %s to reach A.", n, plural(n, "use", "uses"), target))
			last = "the last "
		}
		n := min(c.Medium, MaxMediumForA)
		out = append(out, fmt.Sprintf("Move %s%d %s to %s to reach A+.", last, n, plural(n, "use", "uses"), target))
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
