package baseline

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

func src(rule, path string, line int, snippet string) model.Finding {
	return model.Finding{RuleID: rule, Kind: model.KindSource, Level: model.LevelCritical, Algorithm: "RSA", Location: model.Location{Path: path, Line: line}, Snippet: snippet}
}

func TestBaselineRoundTrip(t *testing.T) {
	today := []model.Finding{
		src("go-rsa", "a.go", 10, "rsa.GenerateKey(rand.Reader, 2048)"),
		src("go-rsa", "a.go", 20, "rsa.GenerateKey(rand.Reader, 2048)"),
		src("go-ecdsa", "b.go", 5, "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"),
		{RuleID: "ok-rule", Level: model.LevelOK, Location: model.Location{Path: "c.go"}},
		{RuleID: "go-md5", Level: model.LevelHigh, Location: model.Location{Path: "d.go"}, Suppressed: true},
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	n, err := Write(path, today, time.Now())
	if err != nil || n != 3 {
		t.Fatalf("wrote %d, %v", n, err)
	}
	known, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	//code above moved, spacing changed, one more RSA key and a new file
	later := []model.Finding{
		src("go-rsa", "a.go", 14, "rsa.GenerateKey(rand.Reader,   2048)"),
		src("go-rsa", "a.go", 24, "rsa.GenerateKey(rand.Reader, 2048)"),
		src("go-rsa", "a.go", 30, "rsa.GenerateKey(rand.Reader, 2048)"),
		src("go-ecdsa", "b.go", 9, "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"),
		src("go-rsa", "e.go", 1, "rsa.GenerateKey(rand.Reader, 2048)"),
	}
	if got := Mark(later, known); got != 2 {
		t.Errorf("new = %d, want 2", got)
	}
	want := []bool{true, true, false, true, false}
	for i, f := range later {
		if f.Baseline != want[i] {
			t.Errorf("finding %d baseline %v, want %v", i, f.Baseline, want[i])
		}
	}

	//a changed line is a new finding
	changed := []model.Finding{src("go-ecdsa", "b.go", 5, "ecdsa.GenerateKey(elliptic.P384(), rand.Reader)")}
	if Mark(changed, known) != 1 {
		t.Error("changed line should be new")
	}
}

func TestLoadRefusesOtherFiles(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}

// a known finding that got worse is new again; a file without levels works as before
func TestBaselineWorse(t *testing.T) {
	f := model.Finding{RuleID: "py-rsa", Location: model.Location{Path: "a.py", Line: 3}, Snippet: "generate(KEY_SIZE)", Level: model.LevelCritical, KeySize: 2048}
	known := map[string]Entry{}
	for _, e := range Build([]model.Finding{f}, time.Now()).Findings {
		known[e.Fingerprint] = e
	}
	for _, c := range []struct {
		level model.Level
		size  int
		want  int
	}{{model.LevelCritical, 2048, 0}, {model.LevelCritical, 4096, 0}, {model.LevelHigh, 1024, 1}, {model.LevelMedium, 0, 0}} {
		g := f
		g.Level, g.KeySize = c.level, c.size
		if n := Mark([]model.Finding{g}, known); n != c.want {
			t.Errorf("%s %d: %d new, want %d", c.level, c.size, n, c.want)
		}
	}
	for fp := range known {
		known[fp] = Entry{Fingerprint: fp}
	}
	f.Level = model.LevelHigh
	if n := Mark([]model.Finding{f}, known); n != 0 {
		t.Errorf("old file: %d new", n)
	}
}

// keys that look the same share fingerprints by order: taking one away makes the next one no news
func TestBaselineOrder(t *testing.T) {
	key := func(size int) model.Finding {
		return model.Finding{RuleID: "key-rsa", Location: model.Location{Path: "authorized_keys"}, Snippet: "SSH public key", Level: model.LevelCritical, KeySize: size}
	}
	known := map[string]Entry{}
	for _, e := range Build([]model.Finding{key(4096), key(2048)}, time.Now()).Findings {
		known[e.Fingerprint] = e
	}
	for _, c := range []struct {
		sizes []int
		want  int
	}{{[]int{2048}, 0}, {[]int{2048, 4096}, 0}, {[]int{2048, 2048}, 1}, {[]int{1024}, 1}} {
		var fs []model.Finding
		for _, s := range c.sizes {
			fs = append(fs, key(s))
		}
		if n := Mark(fs, known); n != c.want {
			t.Errorf("%v: %d new, want %d", c.sizes, n, c.want)
		}
	}
}
