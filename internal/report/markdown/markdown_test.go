package markdown

import (
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
)

func TestWrite(t *testing.T) {
	res := &model.ScanResult{FilesScanned: 3, Grade: "C", Profile: "cnsa2", NextSteps: []string{"Replace RSA"}}
	for i := 1; i <= 7; i++ {
		res.Findings = append(res.Findings, model.Finding{RuleID: "py-rsa-keygen", Kind: model.KindSource, Algorithm: "RSA", KeySize: 2048, Level: model.LevelCritical,
			Location: model.Location{Path: "src/a b.py", Line: i}, Fix: "Use ML-KEM | ML-DSA"})
	}
	res.Findings = append(res.Findings,
		model.Finding{RuleID: "py-md5", Kind: model.KindSource, Algorithm: "MD5", Level: model.LevelHigh, Location: model.Location{Path: "x.py", Line: 1}, Suppressed: true},
		model.Finding{RuleID: "tls-no-tls13", Kind: model.KindEndpoint, Algorithm: "TLS 1.2", Level: model.LevelHigh, Description: "only <b>TLS 1.2</b>", Location: model.Location{Endpoint: "tls://h:443"}},
		model.Finding{RuleID: "py-aes", Kind: model.KindSource, Algorithm: "AES-256", Level: model.LevelOK, Location: model.Location{Path: "y.py", Line: 2}})
	var b strings.Builder
	if err := Write(&b, res, Options{LinkBase: "https://github.com/o/r/blob/abc/"}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"## qshift: grade C",
		"| 7 | 1 | 0 | 0 | 1 | 0 | 1 |",
		"- Replace RSA",
		"[`src/a b.py:1`](https://github.com/o/r/blob/abc/src/a%20b.py#L1)",
		"and 2 more",
		"Use ML-KEM \\| ML-DSA",
		"&lt;b&gt;TLS 1.2&lt;/b&gt;",
		"`tls://h:443`",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "py-md5") || strings.Contains(out, "py-aes") {
		t.Errorf("ignored or ready findings listed:\n%s", out)
	}
	if strings.Index(out, "Quantum-vulnerable | RSA-2048") > strings.Index(out, "Weak today | `tls") {
		t.Errorf("critical should come first:\n%s", out)
	}
}

func TestWriteHostilePath(t *testing.T) {
	res := &model.ScanResult{FilesScanned: 1, Grade: "F", Findings: []model.Finding{
		{RuleID: "py-rsa", Kind: model.KindSource, Algorithm: "RSA", Level: model.LevelCritical, Location: model.Location{Path: "a|b\nc`d.py", Line: 2}},
		{RuleID: "tls-no-tls13", Kind: model.KindEndpoint, Level: model.LevelHigh, Location: model.Location{Endpoint: "tls://h|x:443"}},
	}}
	var b strings.Builder
	if err := Write(&b, res, Options{LinkBase: "https://github.com/o/r/blob/abc/"}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"[`a\\|b cd.py:2`](https://github.com/o/r/blob/abc/a%7Cb%0Ac%60d.py#L2)", "`tls://h\\|x:443`"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	//every table row still has exactly 4 cells
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "py-rsa") || strings.Contains(line, "tls-no-tls13") {
			cells := strings.Count(strings.ReplaceAll(line, "\\|", ""), "|")
			if cells != 5 {
				t.Errorf("row has %d separators: %q", cells, line)
			}
		}
	}
}

func TestWriteSettings(t *testing.T) {
	res := &model.ScanResult{FilesScanned: 1, Grade: "A", Excluded: []string{"vendor/**"}, Warnings: []string{"not scanned: x (permission denied)"},
		Findings: []model.Finding{{RuleID: "py-hashlib-md5", Level: model.LevelInfo, LevelSetBy: ".qshift.yml", Location: model.Location{Path: "a.py", Line: 1}}}}
	var b strings.Builder
	if err := Write(&b, res, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"**Settings and warnings**", `vendor/\*\*`, "1 finding rated at a level set in the config file", "permission denied"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
}
