package grade

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
)

type sharedCases struct {
	Algorithms struct {
		NISTApproved    []string `json:"nistApproved"`
		NotNISTApproved []string `json:"notNistApproved"`
		EUAgreed        []string `json:"euAgreed"`
		NotEUAgreed     []string `json:"notEuAgreed"`
		SAAccepted      []string `json:"saAccepted"`
		NotSAAccepted   []string `json:"notSaAccepted"`
	} `json:"algorithms"`
	Cases []struct {
		Name     string `json:"name"`
		Profile  string `json:"profile"`
		Findings []struct {
			Level      model.Level `json:"level"`
			RuleID     string      `json:"ruleId"`
			Algorithm  string      `json:"algorithm"`
			Endpoint   string      `json:"endpoint"`
			Suppressed bool        `json:"suppressed"`
			WaitingOn  string      `json:"waitingOn"`
		} `json:"findings"`
		Grade  string `json:"grade"`
		Counts Counts `json:"counts"`
	} `json:"cases"`
}

func load(t *testing.T) sharedCases {
	t.Helper()
	b, err := os.ReadFile("../../testdata/grade/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c sharedCases
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSharedCases(t *testing.T) {
	c := load(t)
	for _, a := range c.Algorithms.NISTApproved {
		if !NISTApproved(a) {
			t.Errorf("NISTApproved(%q) false", a)
		}
	}
	for _, a := range c.Algorithms.NotNISTApproved {
		if NISTApproved(a) {
			t.Errorf("NISTApproved(%q) true", a)
		}
	}
	for _, a := range c.Algorithms.EUAgreed {
		if !EUAgreed(a) {
			t.Errorf("EUAgreed(%q) false", a)
		}
	}
	for _, a := range c.Algorithms.NotEUAgreed {
		if EUAgreed(a) {
			t.Errorf("EUAgreed(%q) true", a)
		}
	}
	for _, a := range c.Algorithms.SAAccepted {
		if !SAAccepted(a) {
			t.Errorf("SAAccepted(%q) false", a)
		}
	}
	for _, a := range c.Algorithms.NotSAAccepted {
		if SAAccepted(a) {
			t.Errorf("SAAccepted(%q) true", a)
		}
	}
	for _, tc := range c.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			var fs []model.Finding
			for _, f := range tc.Findings {
				fs = append(fs, model.Finding{Level: f.Level, RuleID: f.RuleID, Algorithm: f.Algorithm, Location: model.Location{Endpoint: f.Endpoint}, Suppressed: f.Suppressed, WaitingOn: f.WaitingOn})
			}
			s := Summarize(tc.Profile, Apply(tc.Profile, fs))
			if s.Grade != tc.Grade || s.Counts != tc.Counts {
				t.Errorf("got %s %+v, want %s %+v", s.Grade, s.Counts, tc.Grade, tc.Counts)
			}
		})
	}
}

func TestNextSteps(t *testing.T) {
	steps := NextSteps(ProfileCNSA2, Counts{Critical: 2, High: 3, EndpointHigh: 1, Medium: 5})
	want := []string{"to reach D", "to reach C", "to reach B", "2 more uses", "the last 3 uses to CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384) to reach A+"}
	if len(steps) != len(want) {
		t.Fatalf("steps %q", steps)
	}
	for i, w := range want {
		if !strings.Contains(steps[i], w) {
			t.Errorf("step %d %q, want %q", i, steps[i], w)
		}
	}
	if s := NextSteps(ProfileCNSA2, Counts{Critical: 5, Transit: 2}); len(s) != 1 || !strings.Contains(s[0], "to reach A+: first the 2 that may protect data") || !strings.HasSuffix(s[0], "then the 3 signatures.") {
		t.Errorf("transit split %q", s)
	}
	if s := NextSteps(ProfileCNSA2, Counts{Critical: 2, Transit: 2}); len(s) != 1 || strings.Contains(s[0], "first the") {
		t.Errorf("no split when all are transit %q", s)
	}
	c := Count([]model.Finding{{RuleID: "go-ecdh", Level: model.LevelCritical, Primitive: "key-agreement"}, {RuleID: "go-ecdsa", Level: model.LevelCritical, Primitive: "signature"}})
	if c.Critical != 2 || c.Transit != 1 {
		t.Errorf("count %+v", c)
	}
	if s := NextSteps(ProfileCNSA2, Counts{OK: 4}); len(s) != 0 {
		t.Errorf("A+ has no next steps: %q", s)
	}
	if s := NextSteps(ProfileNIST, Counts{Medium: 4}); len(s) != 2 || !strings.Contains(s[0], "NIST standardized post-quantum algorithms") {
		t.Errorf("nist wording %q", s)
	}
}

func TestParseProfile(t *testing.T) {
	if p, err := ParseProfile(""); err != nil || p != ProfileCNSA2 {
		t.Errorf("default %q %v", p, err)
	}
	if _, err := ParseProfile("fips"); err == nil {
		t.Error("want an error")
	}
}

func TestProfileName(t *testing.T) {
	for p, want := range map[string]string{"": "CNSA 2.0", ProfileCNSA2: "CNSA 2.0", ProfileNIST: "NIST (FIPS 203, 204, 205)", ProfileEU: "EU (ECCG ACM 3.0)", ProfileSA: "Saudi Arabia (NCA NCS-2:2026)"} {
		if got := ProfileName(p); got != want {
			t.Errorf("ProfileName(%q) = %q, want %q", p, got, want)
		}
	}
	for _, p := range Profiles {
		if ProfileText(p) == "" || p != ProfileCNSA2 && ProfileText(p) == ProfileText(ProfileCNSA2) {
			t.Errorf("ProfileText(%q) missing or the cnsa2 one", p)
		}
	}
}
