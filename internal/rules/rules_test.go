package rules

import (
	"regexp"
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

func TestInventoryRulesLoad(t *testing.T) {
	inv, err := LoadInventory(rulefiles.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	//one set of both would fail on an id the two share
	if _, err := NewSet(builtin, inv); err != nil {
		t.Fatal(err)
	}
	for _, r := range inv {
		if !r.Inventory() || r.Level() != "ok" || !strings.HasPrefix(r.ID, "inv-") {
			t.Errorf("inventory rule %s: inventory %v, level %s", r.ID, r.Inventory(), r.Level())
		}
	}
	for _, r := range builtin {
		if r.Inventory() {
			t.Errorf("built-in rule %s loaded as inventory", r.ID)
		}
	}
	//an inventory rule has no level, a detection rule needs one
	body := "id: x\nlanguage: python\nmatch: {patterns: ['a']}\nfinding: {algorithm: A}\n"
	if _, err := LoadInventory(fstest.MapFS{"r.yaml": {Data: []byte(body)}}); err != nil {
		t.Errorf("inventory rule without level: %v", err)
	}
	if _, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}}); err == nil {
		t.Error("detection rule without level: expected an error")
	}
	body = "id: x\nlanguage: python\nmatch: {patterns: ['a']}\nfinding: {algorithm: A, level: high}\n"
	if _, err := LoadInventory(fstest.MapFS{"r.yaml": {Data: []byte(body)}}); err == nil {
		t.Error("inventory rule with a level: expected an error")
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

func TestCalls(t *testing.T) {
	body := "id: x\nlanguage: python\nmatch: {library: acme_seal, calls: [acme_seal.keys.new_rsa, 'acme::Signer::new']}\nfinding: {algorithm: RSA, level: critical}\n"
	rs, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	r := rs[0]
	if !r.Gate([]byte("from acme_seal import keys")) || r.Gate([]byte("from other import keys")) {
		t.Error("library gate")
	}
	for _, line := range []string{"k = keys.new_rsa(2048)", "k = acme_seal.keys.new_rsa (2048)", "k = new_rsa(2048)", "s = Signer::new(k)", "s = acme::Signer::new(k)"} {
		if r.MatchLine(line) < 0 {
			t.Errorf("should match: %s", line)
		}
	}
	if at := r.MatchLine("k = keys.new_rsa(2048)"); at != 4 {
		t.Errorf("column of the call: %d", at)
	}
	for _, line := range []string{"k = other.new_rsa(2048)", "k = my_new_rsa(2048)", "k = keys.new_rsa_pss(2048)", "s = Other::new(k)", "x = keys.new_rsa"} {
		if r.MatchLine(line) >= 0 {
			t.Errorf("should not match: %s", line)
		}
	}
	bad := map[string]string{
		"bad call":       "id: x\nlanguage: python\nmatch: {calls: ['acme.new rsa']}\nfinding: {algorithm: A, level: high}\n",
		"empty part":     "id: x\nlanguage: python\nmatch: {calls: ['acme..new']}\nfinding: {algorithm: A, level: high}\n",
		"examples empty": "id: x\nlanguage: python\nmatch: {calls: [acme.new]}\nfinding: {algorithm: A, level: high}\nexamples: {skips: ['x']}\n",
	}
	for name, body := range bad {
		if _, err := Load(fstest.MapFS{"r.yaml": {Data: []byte(body)}}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// a rule whose patterns match MD2 or MD4 must name it in its algorithm group, or findings and the CBOM cannot name it
func TestWeakHashNamesInGroup(t *testing.T) {
	rs, err := Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		pats := strings.Join(append(append([]string{}, r.Match.Patterns...), r.Match.Calls...), " ")
		for _, n := range []string{"MD2", "MD4"} {
			if regexp.MustCompile("(?i)"+n).MatchString(pats) && !strings.Contains(strings.ToUpper(r.Finding.Algorithm), n) {
				t.Errorf("rule %s matches %s but its algorithm %q does not name it", r.ID, n, r.Finding.Algorithm)
			}
		}
	}
}
