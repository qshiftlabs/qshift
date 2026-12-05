package rules

import (
	"sort"
	"strings"
	"testing"

	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func TestNeedlesOf(t *testing.T) {
	cases := []struct {
		patterns []string
		exact    string
		fold     string
		ok       bool
	}{
		{[]string{`(^|[^\w>:$\\])(md5|sha1|md5_file|sha1_file)\s*\(`}, "md5,md5_file,sha1,sha1_file", "", true},
		{[]string{`\b(RSA|EC)\.Create\s*\(`}, ".Create", "", true},
		{[]string{`(?i)ssl_protocols\s+.*TLSv1(\.1)?\b`}, "", "ssl_protocols", true},
		{[]string{`\bnew\s+(EC|ec)\s*\(`}, "new", "", true},
		{[]string{`[A-Z]+\s*=\s*\d+`}, "", "", false},
		{[]string{`md5\(`, `\b(x|y)\(`}, "", "", false},
		{[]string{`(foo)?bar`}, "bar", "", true},
	}
	for _, c := range cases {
		n, ok := needlesOf(c.patterns)
		sort.Strings(n.exact)
		if ok != c.ok || strings.Join(n.exact, ",") != c.exact || strings.Join(n.fold, ",") != c.fold {
			t.Errorf("%v: got %v %v %v", c.patterns, ok, n.exact, n.fold)
		}
	}
}

// a line that matches a rule must always pass the quick file check
func TestNeedlesNeverHideAMatch(t *testing.T) {
	lines := []string{
		"h = MD5.Create();", "x = hashlib.MD5(b)", "SSL_PROTOCOLS TLSv1;", "ssl_protocols TLSv1.1;",
		"$h = md5_file($f);", "var r = RSA.Create();", "k := ecdsa.GenerateKey(elliptic.P256(), r)",
	}
	rs, err := Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		for _, l := range lines {
			if r.MatchLine(l) >= 0 && !r.MayMatch(l, strings.ToLower(l)) {
				t.Errorf("rule %s: line %q matches but the quick check says no", r.ID, l)
			}
		}
	}
}
