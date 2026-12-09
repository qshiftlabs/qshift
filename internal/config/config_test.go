package config

import (
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/until"
)

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pattern, rel string
		want         bool
	}{
		{"docs", "docs", true},
		{"docs", "docs/a.py", true},
		{"docs", "src/docs/a.py", true},
		{"docs/", "docs/a.py", true},
		{"/docs", "docs/a.py", true},
		{"/docs", "src/docs/a.py", false},
		{"src/legacy", "src/legacy/old.c", true},
		{"src/legacy", "lib/src/legacy/old.c", false},
		{"src/**/gen", "src/a/b/gen/x.go", true},
		{"src/**/gen", "src/gen/x.go", true},
		{"**/*.min.js", "web/js/app.min.js", true},
		{"*.py", "tools/x.py", true},
		{"tools/*.py", "tools/sub/x.py", false},
		{"./examples", "examples/a.go", true},
	}
	for _, c := range cases {
		if got := MatchPath(c.pattern, c.rel); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", c.pattern, c.rel, got, c.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"unknown key":        "profle: nist\n",
		"bad fail-on":        "fail-on: severe\n",
		"suppress no reason": "suppress:\n  - rule: py-hashlib-md5\n",
		"suppress no rule":   "suppress:\n  - reason: x\n",
		"level missing":      "levels:\n  - rule: x\n    reason: y\n",
		"level in suppress":  "suppress:\n  - rule: x\n    level: info\n    reason: y\n",
		"bad glob":           "ignore:\n  - \"src/[\"\n",
		"bad until":          "suppress:\n  - rule: x\n    reason: y\n    until: 2027-13-01\n",
		"until in levels":    "levels:\n  - rule: x\n    level: info\n    reason: y\n    until: 2027-06-30\n",
	}
	for name, src := range cases {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: no error for %q", name, src)
		}
	}
	if c, err := Parse(nil); err != nil || c == nil {
		t.Errorf("empty config: %v", err)
	}
}

func TestApply(t *testing.T) {
	c, err := Parse([]byte(`
suppress:
  - rule: py-hashlib-md5
    path: tools
    reason: checksum of a public download
  - rule: never-*
    reason: stale entry
levels:
  - rule: dep-*
    path: legacy/requirements.txt
    level: info
    reason: legacy tool, removed in 2027
`))
	if err != nil {
		t.Fatal(err)
	}
	c.Path = "/repo/.qshift.yml"
	fs := []model.Finding{
		{RuleID: "py-hashlib-md5", Location: model.Location{Path: "tools/sum.py", Line: 3}, Level: model.LevelHigh},
		{RuleID: "py-hashlib-md5", Location: model.Location{Path: "app/sum.py", Line: 3}, Level: model.LevelHigh},
		{RuleID: "dep-pypi-cryptography", Location: model.Location{Path: "legacy/requirements.txt", Line: 1}, Level: model.LevelMedium, Description: "Versions before 48.0.0 have no ML-KEM"},
		{RuleID: "tls-no-pq-kex", Location: model.Location{Endpoint: "tls://h:443"}, Level: model.LevelCritical},
	}
	out, warn := c.Apply(fs)
	if !out[0].Suppressed || out[0].SuppressedBy != ".qshift.yml" || out[0].SuppressReason != "checksum of a public download" {
		t.Errorf("tools finding %+v", out[0])
	}
	if out[1].Suppressed {
		t.Error("app finding should stay active")
	}
	if out[2].Level != model.LevelInfo || !strings.Contains(out[2].Description, "level info set by .qshift.yml, was medium: legacy tool") {
		t.Errorf("level override %+v", out[2])
	}
	if out[3].Suppressed || out[3].Level != model.LevelCritical {
		t.Error("server finding without path must not match path entries")
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "suppress 2 (rule never-*) matched no finding") {
		t.Errorf("warnings %v", warn)
	}
}

func TestSuppressUntil(t *testing.T) {
	old := until.Today
	defer func() { until.Today = old }()
	c, err := Parse([]byte("suppress:\n  - rule: x\n    reason: plant scanners\n    until: 2027-06-30\n"))
	if err != nil {
		t.Fatal(err)
	}
	until.Today = func() string { return "2027-06-30" }
	out, warn := c.Apply([]model.Finding{{RuleID: "x"}})
	if !out[0].Suppressed || out[0].SuppressReason != "plant scanners (until 2027-06-30)" || len(warn) != 0 {
		t.Errorf("on the last day: %+v %v", out[0], warn)
	}
	until.Today = func() string { return "2027-07-01" }
	out, warn = c.Apply([]model.Finding{{RuleID: "x"}})
	if out[0].Suppressed || len(warn) != 1 || !strings.Contains(warn[0], "expired on 2027-06-30: its findings count again") {
		t.Errorf("after it: %+v %v", out[0], warn)
	}
}

func TestInlineSuppressionKept(t *testing.T) {
	c, _ := Parse([]byte("suppress:\n  - rule: \"*\"\n    reason: all\n"))
	out, _ := c.Apply([]model.Finding{{RuleID: "x", Suppressed: true, SuppressReason: "inline reason"}})
	if out[0].SuppressReason != "inline reason" || out[0].SuppressedBy != "" {
		t.Errorf("inline suppression overwritten: %+v", out[0])
	}
}

func TestSuppressOnlyInlineNotStale(t *testing.T) {
	c, _ := Parse([]byte("suppress:\n  - rule: x\n    reason: all\n"))
	_, warn := c.Apply([]model.Finding{{RuleID: "x", Suppressed: true, SuppressReason: "inline reason"}})
	if len(warn) != 0 {
		t.Errorf("warnings %v", warn)
	}
}

func TestParseChecks(t *testing.T) {
	for _, src := range []string{"fail-on: info\n", "fail-on: ok\n", "profile: fips\n"} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("no error for %q", src)
		}
	}
	if _, err := Parse([]byte("fail-on: medium\nprofile: nist\n")); err != nil {
		t.Error(err)
	}
}

func TestIgnoreEntries(t *testing.T) {
	c, err := Parse([]byte("ignore:\n  - docs\n  - \"!docs/keep.py\"\n  - build/\n  - vendor\n  - nowhere\n"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"docs/a.py":    true,
		"docs/keep.py": false,
		"build/x.py":   true,
		"src/build":    false,
		"src/main.py":  false,
	}
	for rel, want := range cases {
		if got := c.Excluded(rel); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", rel, got, want)
		}
	}
	if !c.ExcludedPath("src/build", true) {
		t.Error("build/ should match the folder")
	}
	_, warn := c.Apply(nil)
	if len(warn) != 1 || !strings.Contains(warn[0], "ignore 5 (nowhere) matched no path") {
		t.Errorf("warnings %v", warn)
	}
}
