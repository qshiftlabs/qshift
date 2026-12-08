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
