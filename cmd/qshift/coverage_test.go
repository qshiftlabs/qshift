package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/walk"
)

func coverageProject(t *testing.T, other bool) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"main.go":                     "package main\n\nimport \"crypto/rsa\"\n\nvar _ = rsa.GenerateKey\n",
		"main_test.go":                "package main\n",
		"README.md":                   "# demo\n",
		"node_modules/x/index.js":     "require('crypto')\n",
		"web/node_modules/y/index.js": "require('crypto')\n",
		"vendor/github.com/a/b/c.go":  "package b\n",
	}
	if other {
		files["app/lib/Main.pm"] = "use Crypt::OpenSSL::RSA;\n"
		files["app/lib/Util.pm"] = "package Util;\n"
		files["scripts/Init.hs"] = "main = print 1\n"
	}
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestScanCoverage(t *testing.T) {
	dir := coverageProject(t, true)
	var out, errOut bytes.Buffer
	sarifFile := filepath.Join(t.TempDir(), "out.sarif")
	cbomFile := filepath.Join(t.TempDir(), "out.cbom.json")
	mdFile := filepath.Join(t.TempDir(), "out.md")
	htmlFile := filepath.Join(t.TempDir(), "out.html")
	if code := run([]string{"scan", dir, "--format", "json", "--sarif", sarifFile, "--cbom", cbomFile, "--markdown", mdFile, "--html", htmlFile}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var res model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	c := res.Coverage
	if c == nil {
		t.Fatal("no coverage")
	}
	//main.go, main_test.go, README.md and the three Perl and Haskell files; node_modules and vendor are not listed
	if c.FilesFound != 6 || c.FilesAnalyzed != res.FilesScanned || !c.Partial || c.TestFiles != 1 || c.NotRead != 0 {
		t.Errorf("coverage %+v", c)
	}
	want := []model.CoverageCount{{Name: "Perl", Count: 2}, {Name: "Haskell", Count: 1}}
	if len(c.NotAnalyzed) != 2 || c.NotAnalyzed[0] != want[0] || c.NotAnalyzed[1] != want[1] {
		t.Errorf("not analyzed %+v", c.NotAnalyzed)
	}
	if len(c.SkippedFolders) != 2 || c.SkippedFolders[0] != (model.CoverageCount{Name: "node_modules", Count: 2}) || c.SkippedFolders[1].Name != "vendor" {
		t.Errorf("skipped folders %+v", c.SkippedFolders)
	}
	lines := c.Lines()
	if len(lines) != 3 || lines[1] != "3 code files not analyzed, no rules for the language yet: Perl (2), Haskell" ||
		!strings.Contains(lines[2], "folders node_modules/ (2), vendor/, 1 test file") {
		t.Errorf("lines %q", lines)
	}
	if len(res.NextSteps) == 0 || !strings.HasPrefix(res.NextSteps[0], "Most code here is in Perl, which qshift has no rules for yet: the grade covers only the 1 file") {
		t.Errorf("next steps %q", res.NextSteps)
	}
	for file, want := range map[string]string{sarifFile: `"coverage": {`, cbomFile: `"aggregate": "incomplete"`, mdFile: "Perl (2), Haskell", htmlFile: "Not covered"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s has no %q", filepath.Base(file), want)
		}
	}

	out.Reset()
	if code := run([]string{"scan", dir}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "Coverage: 1 of 6 files analyzed") {
		t.Errorf("text exit %d: %s", code, out.String())
	}
	if code := run([]string{"scan", dir, "--fail-on-partial"}, &out, &errOut); code != exitFindings || !strings.Contains(errOut.String(), "partial scan: 3 code files") {
		t.Errorf("--fail-on-partial exit %d: %s", code, errOut.String())
	}
	//--tests reads the test file, so it is no longer counted as left out
	out.Reset()
	if code := run([]string{"scan", dir, "--tests", "--format", "json"}, &out, &errOut); code != exitOK {
		t.Fatalf("--tests exit %d", code)
	}
	var withTests model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &withTests); err != nil || withTests.Coverage.TestFiles != 0 {
		t.Errorf("--tests coverage %+v %v", withTests.Coverage, err)
	}
}

func TestScanCoverageComplete(t *testing.T) {
	dir := coverageProject(t, false)
	var out, errOut bytes.Buffer
	cbomFile := filepath.Join(t.TempDir(), "out.cbom.json")
	if code := run([]string{"scan", dir, "--format", "json", "--fail-on-partial", "--cbom", cbomFile}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var res model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Coverage.Partial || len(res.Coverage.NotAnalyzed) != 0 {
		t.Errorf("coverage %+v", res.Coverage)
	}
	b, _ := os.ReadFile(cbomFile)
	if strings.Contains(string(b), "compositions") {
		t.Error("a complete scan must not state compositions")
	}
}

func TestGeneratedFilesAreNamed(t *testing.T) {
	c := coverageOf([]walk.File{{Rel: "a.min.js"}, {Rel: "b.pb.go"}, {Rel: "c.go"}}, 1, 0, nil, true)
	if lines := c.Lines(); c.GeneratedFiles != 2 || len(lines) != 2 || !strings.HasPrefix(lines[1], "not scanned: 2 minified or generated files") {
		t.Errorf("%+v %q", c, lines)
	}
}

// a file that two scans read is one file
func TestCoverageCountsFilesOnce(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "setup.py"), []byte("setup(install_requires=[\"cryptography==41.0.0\"])\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	run([]string{"scan", dir, "--format", "json"}, &out, &errOut)
	var res model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 1 || res.Coverage.FilesAnalyzed != 1 || res.Coverage.FilesFound != 1 {
		t.Errorf("%d scanned, %+v", res.FilesScanned, res.Coverage)
	}
}
