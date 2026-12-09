package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
)

func writeResult(t *testing.T, dir, name, grade string, fs ...model.Finding) string {
	t.Helper()
	b, err := json.Marshal(model.ScanResult{Tool: "qshift", Grade: grade, Findings: fs})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiff(t *testing.T) {
	dir := t.TempDir()
	rsa := model.Finding{RuleID: "py-rsa-keygen", Level: model.LevelCritical, Algorithm: "RSA", Location: model.Location{Path: "a.py", Line: 3}, Snippet: "rsa.generate_private_key(65537, 2048)"}
	md5 := model.Finding{RuleID: "py-md5", Level: model.LevelHigh, Algorithm: "MD5", Location: model.Location{Path: "b.py", Line: 9}, Snippet: "hashlib.md5(x)"}
	moved := rsa
	moved.Location.Line = 40
	ignored := md5
	ignored.Location.Path, ignored.Suppressed = "c.py", true

	oldP := writeResult(t, dir, "old.json", "D", rsa, md5)
	newP := writeResult(t, dir, "new.json", "C", moved, ignored)
	var out, errb bytes.Buffer
	if code := run([]string{"diff", oldP, newP}, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	s := out.String()
	//a finding that only moved lines is not new; a suppressed one does not count
	if !strings.HasPrefix(s, "Better: grade D to C, 0 new, 1 fixed; quantum-vulnerable 1 to 1, weak today 1 to 0.") || !strings.Contains(s, "Fixed (1):") || strings.Contains(s, "New (") {
		t.Errorf("text:\n%s", s)
	}

	worse := writeResult(t, dir, "worse.json", "D", rsa, md5, model.Finding{RuleID: "py-sha1", Level: model.LevelHigh, Algorithm: "SHA-1", Location: model.Location{Path: "d.py", Line: 1}, Snippet: "hashlib.sha1()"})
	out.Reset()
	if code := run([]string{"diff", "--fail-on", "high", oldP, worse}, &out, &errb); code != exitFindings {
		t.Errorf("--fail-on high with a new high finding: exit %d", code)
	}
	if !strings.HasPrefix(out.String(), "Worse: grade stays D, 1 new, 0 fixed") {
		t.Errorf("worse: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"diff", "--format", "json", oldP, oldP}, &out, &errb); code != exitOK {
		t.Fatal(code)
	}
	var d diffResult
	if err := json.Unmarshal(out.Bytes(), &d); err != nil || d.Verdict != "same" || joinLevels(d.New) != "critical=1 high=1 medium=0 info=0" {
		t.Errorf("json: %v %+v", err, d)
	}
	if code := run([]string{"diff", oldP}, &out, &errb); code != exitError {
		t.Errorf("one file: exit %d", code)
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"tool":"other"}`), 0o600)
	if code := run([]string{"diff", oldP, bad}, &out, &errb); code != exitError {
		t.Errorf("not a qshift result: exit %d", code)
	}
}

func TestExplain(t *testing.T) {
	cases := map[string]string{
		"tls-no-pq-kex":       "Level: critical",
		"dep-end-of-support":  "Level: high",
		"py-cryptography-dh":  "How to fix:",
		"dep-c-openssl":       "Versions before 3.5.0",
		"dep-c-openssl-ok":    "Level: ok",
		"cert-ca-p256-chrome": "Level: medium",
	}
	for id, want := range cases {
		var out, errb bytes.Buffer
		if code := run([]string{"explain", id}, &out, &errb); code != exitOK || !strings.Contains(out.String(), want) {
			t.Errorf("%s: exit %d, %q\n%s", id, code, want, out.String()+errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"explain", "tls-no-pq"}, &out, &errb); code != exitError || !strings.Contains(errb.String(), "tls-no-pq-kex") {
		t.Errorf("near miss: %s", errb.String())
	}
}

func TestDiffMarkdown(t *testing.T) {
	dir := t.TempDir()
	rsa := model.Finding{RuleID: "py-rsa-keygen", Level: model.LevelCritical, Algorithm: "RSA", KeySize: 2048, Location: model.Location{Path: "src/a b.py", Line: 3}, Snippet: "rsa.generate_private_key(65537, 2048)", Fix: "Use ML-KEM"}
	dep := model.Finding{RuleID: "dep-node-forge", Kind: model.KindDependency, Level: model.LevelHigh, Algorithm: "RSA/MD5", Location: model.Location{Path: "package.json", Line: 4}, Package: &model.PackageInfo{Ecosystem: "npm", Name: "node-forge", Version: "1.3.1"}}
	note := model.Finding{RuleID: "py-note", Level: model.LevelInfo, Algorithm: "X", Location: model.Location{Path: "n.py", Line: 1}, Snippet: "x"}
	old := model.Finding{RuleID: "py-md5", Level: model.LevelHigh, Algorithm: "MD5", Location: model.Location{Path: "b.py", Line: 9}, Snippet: "hashlib.md5(x)"}

	base := writeResult(t, dir, "base.json", "C", old)
	head := writeResult(t, dir, "head.json", "D", old, rsa, dep, note)
	var out, errb bytes.Buffer
	if code := run([]string{"diff", base, head, "--format", "markdown", "--link-base", "https://github.com/o/r/blob/abc/"}, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	md := out.String()
	for _, want := range []string{
		"<!-- qshift-pr-comment -->\n",
		"### qshift: this pull request adds 2 findings",
		"1 quantum-vulnerable, 1 weak today. Grade C on the base branch, D with this pull request.",
		"| Quantum-vulnerable | [`src/a b.py:3`](https://github.com/o/r/blob/abc/src/a%20b.py#L3) | RSA-2048 | Use ML-KEM |",
		"| Weak today | [`package.json:4`](https://github.com/o/r/blob/abc/package.json#L4) | RSA/MD5 (node-forge 1.3.1) |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in\n%s", want, md)
		}
	}
	if strings.Contains(md, "b.py:9") || strings.Contains(md, "n.py") {
		t.Errorf("lists a base finding or a note:\n%s", md)
	}

	out.Reset()
	if code := run([]string{"diff", head, head, "--format", "markdown"}, &out, &errb); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if want := "<!-- qshift-pr-comment -->\n### qshift: no new quantum-vulnerable or weak cryptography\n\nThe latest push no longer adds any finding the base branch does not have. The grade stays D.\n"; out.String() != want {
		t.Errorf("got %q", out.String())
	}
}
