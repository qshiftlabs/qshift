package rules

import (
	"strings"
	"testing"
	"testing/fstest"

	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func TestBuiltinRulesLoad(t *testing.T) {
	rs, err := Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.All()) < 20 {
		t.Fatalf("expected at least 20 built-in rules, got %d", len(set.All()))
	}
	for _, lang := range Languages {
		if len(set.ForLanguage(lang)) == 0 {
			t.Errorf("no %s rules", lang)
		}
	}
	for _, r := range set.All() {
		if r.Finding.CNSA2 == "" || r.Finding.Fix == "" {
			t.Errorf("rule %s: cnsa2 and fix text are required for built-in rules", r.ID)
		}
		if !strings.HasPrefix(r.ID, map[string]string{"python": "py-", "csharp": "cs-", "javascript": "js-", "java": "java-", "go": "go-", "c": "c-", "rust": "rust-", "php": "php-", "ruby": "ruby-", "swift": "swift-", "conf": "conf-"}[r.Language]) {
			t.Errorf("rule %s: id prefix does not match language %s", r.ID, r.Language)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"bad level":     "id: x\nlanguage: python\nmatch: {patterns: ['a']}\nfinding: {algorithm: A, level: severe}\n",
		"bad regex":     "id: x\nlanguage: python\nmatch: {patterns: ['(']}\nfinding: {algorithm: A, level: high}\n",
		"no patterns":   "id: x\nlanguage: python\nfinding: {algorithm: A, level: high}\n",
		"unknown field": "id: x\nlanguage: python\nmatch: {patterns: ['a']}\nfinding: {algorithm: A, level: high}\nseverity: 3\n",
		"unknown lang":  "id: x\nlanguage: kotlin\nmatch: {patterns: ['a']}\nfinding: {algorithm: A, level: high}\n",
		"capture group": "id: x\nlanguage: python\nmatch: {patterns: ['a']}\nfinding: {algorithm: A, level: high, key_size_capture: '\\d+'}\n",
	}
	for name, body := range cases {
		_, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}})
		if err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDuplicateIDs(t *testing.T) {
	body := "id: x\nlanguage: python\nmatch: {patterns: ['a']}\nfinding: {algorithm: A, level: high}\n"
	rs, err := Load(fstest.MapFS{"a.yaml": {Data: []byte(body)}, "b.yml": {Data: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSet(rs); err == nil {
		t.Fatal("expected duplicate id error")
	}
}

func TestNotPatterns(t *testing.T) {
	body := "id: x\nlanguage: go\nmatch: {patterns: ['CurvePreferences'], not_patterns: ['MLKEM']}\nfinding: {algorithm: A, level: high}\n"
	rs, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].MatchLine("CurvePreferences: []tls.CurveID{tls.X25519}") < 0 {
		t.Error("plain curve list should match")
	}
	if rs[0].MatchLine("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}") >= 0 {
		t.Error("list with MLKEM should not match")
	}
}

func TestGateAndKeySize(t *testing.T) {
	body := "id: x\nlanguage: python\nmatch: {requires_import: [mylib], patterns: ['gen\\(']}\nfinding: {algorithm: A, level: high, key_size_capture: 'bits=(\\d+)'}\n"
	rs, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	r := rs[0]
	if r.Gate([]byte("import other")) || !r.Gate([]byte("import mylib")) {
		t.Error("gate")
	}
	if r.MatchLine("x = gen(bits=4096)") != 4 || r.MatchLine("generate") != -1 {
		t.Error("match")
	}
	if r.KeySize("gen(bits=4096)") != 4096 || r.KeySize("gen()") != 0 {
		t.Error("key size")
	}
}
