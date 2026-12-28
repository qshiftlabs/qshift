package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/attest"
	"github.com/qshiftlabs/qshift/internal/model"
)

var corpus = filepath.Join("..", "..", "testdata", "source")

func TestScanExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", corpus}, &out, &errOut); code != exitOK {
		t.Fatalf("plain scan exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "CRITICAL") || !strings.Contains(out.String(), "SUPPRESSED (5)") {
		t.Errorf("text output:\n%s", out.String())
	}
	//the summary line uses the words of the website, not the level ids
	if !regexp.MustCompile(`\d+ quantum-vulnerable, \d+ weak today, \d+ below profile, \d+ notes?, \d+ ready, 5 ignored`).MatchString(out.String()) ||
		strings.Contains(out.String(), " critical, ") {
		t.Errorf("summary line:\n%s", out.String())
	}
	if code := run([]string{"scan", corpus, "--fail-on", "critical"}, &out, &errOut); code != exitFindings {
		t.Errorf("--fail-on critical after path: exit %d", code)
	}
	if code := run([]string{"scan", "--fail-on", "high", filepath.Join(corpus, "csharp")}, &out, &errOut); code != exitFindings {
		t.Errorf("--fail-on high: exit %d", code)
	}
	if code := run([]string{"scan", "--fail-on", "bogus", corpus}, &out, &errOut); code != exitError {
		t.Errorf("bad level: exit %d", code)
	}
	if code := run([]string{"scan", "does-not-exist"}, &out, &errOut); code != exitError {
		t.Errorf("missing folder: exit %d", code)
	}
}

func TestScanJSON(t *testing.T) {
	var out, errOut bytes.Buffer
	sarifFile := filepath.Join(t.TempDir(), "out.sarif")
	if code := run([]string{"scan", corpus, "--format", "json", "--sarif", sarifFile}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var res struct {
		FilesScanned int `json:"filesScanned"`
		Findings     []struct {
			RuleID string `json:"ruleId"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 71 || len(res.Findings) != 327 {
		t.Errorf("files %d, findings %d", res.FilesScanned, len(res.Findings))
	}
}

func TestScanCBOMInventory(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"app.py": "import hashlib\nlegacy = hashlib.md5(b).hexdigest()\ncontent = hashlib.sha256(b).hexdigest()\n",
	})
	scan := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(append([]string{"scan", dir}, args...), &out, &errOut); code != exitOK {
			t.Fatalf("%v: exit %d: %s", args, code, errOut.String())
		}
		return out.String()
	}
	if cbom := scan("--format", "cbom"); !strings.Contains(cbom, `"name": "SHA-256"`) || !strings.Contains(cbom, "inv-py-hashlib") || !strings.Contains(cbom, `"name": "MD5"`) {
		t.Errorf("CBOM lacks the inventory:\n%s", cbom)
	}
	if cbom := scan("--format", "cbom", "--cbom-findings-only"); strings.Contains(cbom, "SHA-256") || !strings.Contains(cbom, `"name": "MD5"`) {
		t.Errorf("--cbom-findings-only:\n%s", cbom)
	}
	cbomFile := filepath.Join(t.TempDir(), "out.cdx.json")
	stamp := regexp.MustCompile(`"(startedAt|finishedAt)": "[^"]*"`)
	plain := stamp.ReplaceAllString(scan("--format", "json"), "")
	if withCBOM := stamp.ReplaceAllString(scan("--format", "json", "--cbom", cbomFile), ""); withCBOM != plain || strings.Contains(plain, "SHA-256") {
		t.Errorf("JSON changes with the inventory:\n%s\n%s", plain, withCBOM)
	}
	if b, err := os.ReadFile(cbomFile); err != nil || !strings.Contains(string(b), `"name": "SHA-256"`) {
		t.Errorf("--cbom file lacks the inventory: %v", err)
	}
}

func TestScanJSONInventory(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"app.py":     "import hashlib\ncontent = hashlib.sha256(b).hexdigest()\n",
		"nginx.conf": "server {\n  ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;\n}\n",
	})
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir, "--format", "json", "--inventory", "--no-snippets"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var res struct {
		Inventory []struct {
			RuleID    string   `json:"ruleId"`
			Algorithm string   `json:"algorithm"`
			Suites    []string `json:"suites"`
			Location  struct {
				Path string `json:"path"`
				Line int    `json:"line"`
			} `json:"location"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	var sha, suites bool
	for _, it := range res.Inventory {
		sha = sha || (it.Algorithm == "SHA-256" && it.Location.Path == "app.py" && it.Location.Line == 2)
		suites = suites || (it.RuleID == "inv-conf-tls-suites" && len(it.Suites) == 2 && it.Suites[0] == "ECDHE-ECDSA-AES256-GCM-SHA384")
	}
	if !sha || !suites || strings.Contains(out.String(), "hexdigest") || strings.Contains(out.String(), "ssl_ciphers") {
		t.Errorf("inventory in JSON:\n%s", out.String())
	}
}

func TestRulesList(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"rules", "list", "--language", "csharp"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "cs-rsa") || strings.Contains(out.String(), "py-") {
		t.Errorf("rules list:\n%s", out.String())
	}
}

func TestRulesTest(t *testing.T) {
	var out, errOut bytes.Buffer
	//the example of docs/rules.md must keep passing
	if code := run([]string{"rules", "test", "--rules", filepath.Join("..", "..", "docs", "examples", "rules")}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "ok    acme-seal-rsa-key (2 finds, 2 skips)") || !strings.Contains(out.String(), "2 rules tested, 0 failed") {
		t.Errorf("rules test:\n%s", out.String())
	}
	out.Reset()
	if code := run([]string{"rules", "test"}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "ok    java-weak-cipher") {
		t.Errorf("built-in rules test, exit %d:\n%s", code, out.String())
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"mine.yaml": "id: mine\nlanguage: python\nmatch: {calls: [acme.new_rsa]}\nfinding: {algorithm: RSA, level: high}\nexamples: {finds: ['k = acme.other()']}\n---\nid: plain\nlanguage: python\nmatch: {calls: [acme.new_dsa]}\nfinding: {algorithm: DSA, level: high}\n",
	})
	out.Reset()
	if code := run([]string{"rules", "test", "--rules", dir}, &out, &errOut); code != exitFindings || !strings.Contains(out.String(), "FAIL  mine") || !strings.Contains(out.String(), "no examples  plain") {
		t.Errorf("failing rule, exit %d:\n%s", code, out.String())
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

type scanOut struct {
	Profile  string `json:"profile"`
	Grade    string `json:"grade"`
	Findings []struct {
		RuleID       string `json:"ruleId"`
		Kind         string `json:"kind"`
		Level        string `json:"level"`
		Suppressed   bool   `json:"suppressed"`
		SuppressedBy string `json:"suppressedBy"`
		Location     struct {
			Path string `json:"path"`
		} `json:"location"`
	} `json:"findings"`
}

func TestScanConfigAndDependencies(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"app/main.py":             "import hashlib\nfrom cryptography.fernet import Fernet\nhashlib.md5(b'x')\n",
		"tools/sum.py":            "import hashlib\nhashlib.md5(b'x')\n",
		"generated/old.py":        "import hashlib\nhashlib.md5(b'x')\n",
		"requirements.txt":        "cryptography==46.0.1\n",
		"legacy/requirements.txt": "pycrypto==2.6.1\n",
		".qshift.yml": `profile: nist
fail-on: critical
ignore:
  - generated
suppress:
  - rule: py-hashlib-md5
    path: tools
    reason: checksum of a public download
levels:
  - rule: dep-pypi-pycrypto
    level: info
    reason: legacy tool, removed in 2027
  - rule: nothing-matches
    level: info
    reason: stale
`,
	})
	var out, errOut bytes.Buffer
	code := run([]string{"scan", dir, "--format", "json"}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("exit %d (fail-on critical from config, no critical finding): %s", code, errOut.String())
	}
	var res scanOut
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Profile != "nist" {
		t.Errorf("profile %q, want nist from the config", res.Profile)
	}
	got := map[string]string{}
	for _, f := range res.Findings {
		state := f.Level
		if f.Suppressed {
			state += " suppressed by " + f.SuppressedBy
		}
		got[f.Location.Path+" "+f.RuleID] = state
	}
	want := map[string]string{
		"app/main.py py-hashlib-md5":                "high",
		"tools/sum.py py-hashlib-md5":               "high suppressed by .qshift.yml",
		"requirements.txt dep-pypi-cryptography":    "medium",
		"legacy/requirements.txt dep-pypi-pycrypto": "info",
	}
	if len(got) != len(want) {
		t.Errorf("findings %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if !strings.Contains(errOut.String(), "levels 2 (rule nothing-matches) matched no finding") {
		t.Errorf("stale entry warning missing: %q", errOut.String())
	}

	//flags win over the config file
	if code := run([]string{"scan", dir, "--fail-on", "high", "--profile", "cnsa2"}, &out, &errOut); code != exitFindings {
		t.Errorf("--fail-on high over config: exit %d", code)
	}
	out.Reset()
	if code := run([]string{"scan", dir, "--no-config", "--no-dependencies", "--format", "json"}, &out, &errOut); code != exitOK {
		t.Fatalf("--no-config exit %d", code)
	}
	res = scanOut{}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "dependency" || f.Suppressed {
			t.Errorf("--no-config --no-dependencies still gave %s %s", f.RuleID, f.Location.Path)
		}
	}
	if len(res.Findings) != 3 {
		t.Errorf("without config the generated folder is scanned too: %d findings", len(res.Findings))
	}

	writeFiles(t, dir, map[string]string{".qshift.yml": "fail_on: high\n"})
	errOut.Reset()
	if code := run([]string{"scan", dir}, &out, &errOut); code != exitError || !strings.Contains(errOut.String(), "fail_on") {
		t.Errorf("unknown key: exit %d, %q", code, errOut.String())
	}
}

func TestScanNoSnippets(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"app/main.py":      "import hashlib\nhashlib.md5(b'secret-business-logic')\n",
		"requirements.txt": "pycrypto==2.6.1\n",
	})
	scan := func(args ...string) (string, int) {
		var out, errOut bytes.Buffer
		sarifFile := filepath.Join(t.TempDir(), "out.sarif")
		htmlFile := filepath.Join(t.TempDir(), "out.html")
		code := run(append([]string{"scan", dir, "--format", "json", "--sarif", sarifFile, "--html", htmlFile}, args...), &out, &errOut)
		if code != exitOK {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		sarif, _ := os.ReadFile(sarifFile)
		page, _ := os.ReadFile(htmlFile)
		return out.String() + string(sarif) + string(page), strings.Count(out.String(), `"ruleId"`)
	}
	with, n := scan()
	if !strings.Contains(with, "secret-business-logic") || !strings.Contains(with, "pycrypto==2.6.1") {
		t.Fatal("snippets missing in a normal scan")
	}
	without, m := scan("--no-snippets")
	if strings.Contains(without, "secret-business-logic") || strings.Contains(without, "pycrypto==2.6.1") || m != n || n == 0 {
		t.Errorf("--no-snippets: %d findings (want %d), source text still present: %v", m, n, strings.Contains(without, "secret-business-logic"))
	}
	writeFiles(t, dir, map[string]string{".qshift.yml": "snippets: false\n"})
	if fromConfig, _ := scan(); strings.Contains(fromConfig, "secret-business-logic") {
		t.Error("snippets: false in .qshift.yml was ignored")
	}
	if flagWins, _ := scan("--no-snippets=false"); !strings.Contains(flagWins, "secret-business-logic") {
		t.Error("--no-snippets=false should win over the config file")
	}
}

func TestVerifyCommand(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	sk, _ := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	keyFile := filepath.Join(dir, "test.pub")
	os.WriteFile(keyFile, []byte("# test\n"+base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())+"\n"), 0o644)

	listAge := time.Duration(0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != attest.RevocationsPath {
			http.NotFound(w, r)
			return
		}
		list, _ := json.Marshal(attest.Revocations{Type: attest.RevocationsType, Issuer: "QShift Labs", IssuedAt: time.Now().Add(-listAge),
			Revoked: []attest.Revoked{{Scan: "cancelled", RevokedAt: time.Now()}}})
		env, _ := attest.SignRevocations(seed, list)
		w.Write(env)
	}))
	defer srv.Close()

	write := func(id string, expires time.Time) string {
		st := attest.Statement{Type: attest.StatementType, Issuer: "QShift Labs", Subject: attest.Subject{Workspace: "w", Repo: "acme/app"},
			Scan: attest.ScanInfo{ID: id, ScannedAt: expires.Add(-time.Hour), Files: 3, Profile: "cnsa2"}, Result: attest.Result{Grade: "B"},
			ExpiresAt: expires, VerifyURL: srv.URL + "/v/w/acme/app"}
		payload, _ := json.Marshal(st)
		env, err := attest.Sign(seed, payload)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, id+".json")
		os.WriteFile(p, env, 0o644)
		return p
	}
	current := write("current", time.Now().Add(24*time.Hour))
	old := write("old", time.Now().Add(-24*time.Hour))
	cancelled := write("cancelled", time.Now().Add(24*time.Hour))
	cases := []struct {
		age  time.Duration
		args []string
		code int
		want string
	}{
		{0, []string{"verify", current, "--key", keyFile}, exitOK, "Signature valid"},
		{0, []string{"verify", old, "--key", keyFile}, exitFindings, "EXPIRED"},
		{0, []string{"verify", cancelled, "--key", keyFile}, exitError, "CANCELLED"},
		{0, []string{"verify", cancelled, "--key", keyFile, "--offline"}, exitOK, "Not checked whether the owner cancelled"},
		{48 * time.Hour, []string{"verify", cancelled, "--key", keyFile}, exitError, "COULD NOT CHECK"},
		{0, []string{"verify", current}, exitError, "NOT VALID"},
		{0, []string{"verify", keyFile, "--key", keyFile}, exitError, "NOT VALID"},
	}
	for _, c := range cases {
		listAge = c.age
		var out, errOut bytes.Buffer
		code := run(c.args, &out, &errOut)
		if code != c.code || !strings.Contains(out.String(), c.want) {
			t.Errorf("%v: exit %d, want %d with %q\n%s%s", c.args, code, c.code, c.want, out.String(), errOut.String())
		}
	}
}

func TestVerifyRelease(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	sk, _ := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	keyFile := filepath.Join(dir, "test.pub")
	os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())+"\n"), 0o644)
	sums := ""
	for _, name := range []string{"qshift_linux_amd64.tar.gz", "qshift_windows_amd64.zip"} {
		body := []byte("archive " + name)
		os.WriteFile(filepath.Join(dir, name), body, 0o644)
		h := sha256.Sum256(body)
		sums += hex.EncodeToString(h[:]) + "  " + name + "\n"
	}
	sums += strings.Repeat("0", 64) + "  qshift_darwin_arm64.tar.gz\n"
	env, err := attest.SignChecksums(seed, []byte(sums))
	if err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "checksums.txt.sig")
	os.WriteFile(sig, env, 0o644)

	var out, errOut bytes.Buffer
	if code := run([]string{"verify", sig, "--key", keyFile}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "2 downloads match") || !strings.Contains(out.String(), "qshift_darwin_arm64.tar.gz       not here") {
		t.Errorf("valid release: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := run([]string{"verify", sig}, &out, &errOut); code != exitError || !strings.Contains(out.String(), "NOT VALID") {
		t.Errorf("test key accepted by the built-in key: exit %d\n%s", code, out.String())
	}
	os.WriteFile(filepath.Join(dir, "qshift_windows_amd64.zip"), []byte("changed"), 0o644)
	out.Reset()
	if code := run([]string{"verify", sig, "--key", keyFile}, &out, &errOut); code != exitError || !strings.Contains(out.String(), "qshift_windows_amd64.zip         DOES NOT MATCH") {
		t.Errorf("changed download: exit %d\n%s", code, out.String())
	}
}

func TestScanGitignore(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, ".git"), 0o755)
	os.MkdirAll(filepath.Join(root, "app"), 0o755)
	os.MkdirAll(filepath.Join(root, ".wrangler", "tmp"), 0o755)
	os.WriteFile(filepath.Join(root, ".gitignore"), []byte(".wrangler/\n*.bundle.py\n"), 0o644)
	src := []byte("import hashlib\nh = hashlib.md5(b'x')\n")
	os.WriteFile(filepath.Join(root, "app", "main.py"), src, 0o644)
	os.WriteFile(filepath.Join(root, "app", "out.bundle.py"), src, 0o644)
	os.WriteFile(filepath.Join(root, ".wrangler", "tmp", "index.py"), src, 0o644)

	paths := func(args ...string) []string {
		var out, errOut bytes.Buffer
		run(append([]string{"scan", root, "--format", "json", "--no-config"}, args...), &out, &errOut)
		var res struct {
			Findings []struct {
				Location struct{ Path string } `json:"location"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("%v\n%s", err, errOut.String())
		}
		var ps []string
		for _, f := range res.Findings {
			ps = append(ps, f.Location.Path)
		}
		return ps
	}
	if got := strings.Join(paths(), ","); got != "app/main.py" {
		t.Errorf("with .gitignore: %s", got)
	}
	//.wrangler is also a default ignore folder
	if got := strings.Join(paths("--no-gitignore"), ","); !strings.Contains(got, "out.bundle.py") || strings.Contains(got, ".wrangler") {
		t.Errorf("--no-gitignore: %s", got)
	}
	if got := strings.Join(paths("--no-gitignore", "--no-default-ignores"), ","); !strings.Contains(got, ".wrangler/tmp/index.py") {
		t.Errorf("--no-gitignore --no-default-ignores: %s", got)
	}
}

func TestFailOnSkipsWaiting(t *testing.T) {
	waiting := model.Finding{RuleID: "cert-key-rsa", Level: model.LevelCritical, WaitingOn: "public certificate authorities"}
	res := &model.ScanResult{Findings: []model.Finding{waiting}}
	var out, errOut bytes.Buffer
	if code := emit(res, nil, outputOpts{format: "text", threshold: model.LevelHigh}, &out, &errOut); code != exitOK {
		t.Fatalf("waiting finding failed the run: exit %d", code)
	}
	if !strings.Contains(out.String(), "WAITING ON OTHERS (1)") || strings.Contains(out.String(), "CRITICAL (") {
		t.Errorf("waiting finding not in its own group:\n%s", out.String())
	}
	res.Findings = append(res.Findings, model.Finding{RuleID: "tls-no-pq-kex", Level: model.LevelCritical})
	if code := emit(res, nil, outputOpts{format: "text", threshold: model.LevelHigh}, &out, &errOut); code != exitFindings {
		t.Fatalf("critical finding did not fail the run: exit %d", code)
	}
}

func TestScanSymlinkRootAndEmpty(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(src, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	var out, errOut bytes.Buffer
	run([]string{"scan", link, "--format", "json"}, &out, &errOut)
	var res model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err, errOut.String())
	}
	if res.FilesScanned != 1 || len(res.Findings) == 0 {
		t.Errorf("symlinked folder: %d files, %d findings", res.FilesScanned, len(res.Findings))
	}

	empty := filepath.Join(dir, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	htmlPath := filepath.Join(dir, "empty.html")
	if code := run([]string{"scan", empty, "--format", "json", "--html", htmlPath}, &out, &errOut); code != exitOK {
		t.Errorf("empty folder: exit %d", code)
	}
	var none model.ScanResult
	if err := json.Unmarshal(out.Bytes(), &none); err != nil {
		t.Fatal(err)
	}
	if len(none.Warnings) == 0 || !strings.Contains(errOut.String(), "no files scanned") {
		t.Errorf("empty folder gave no warning: %v / %s", none.Warnings, errOut.String())
	}
	if none.Grade != "" || len(none.NextSteps) != 0 {
		t.Errorf("empty folder was graded: %q %v", none.Grade, none.NextSteps)
	}
	if page, err := os.ReadFile(htmlPath); err != nil || !strings.Contains(string(page), "No grade: nothing could be checked") {
		t.Errorf("HTML report of an empty folder: %v", err)
	}
	out.Reset()
	if code := run([]string{"scan", empty, "--fail-on", "medium"}, &out, &errOut); code != exitOK {
		t.Errorf("empty folder with --fail-on: exit %d", code)
	}
	if s := out.String(); !strings.Contains(s, "No grade: nothing could be checked") || strings.Contains(s, "Grade A") {
		t.Errorf("text report of an empty folder:\n%s", s)
	}
	out.Reset()
	run([]string{"scan", empty, "--format", "markdown"}, &out, &errOut)
	if s := out.String(); !strings.Contains(s, "## qshift: grade -") || !strings.Contains(s, "No grade: nothing could be checked.") {
		t.Errorf("markdown report of an empty folder:\n%s", s)
	}
}

func TestBaselineFailsOnlyOnNew(t *testing.T) {
	dir := t.TempDir()
	code := "package main\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc k() { rsa.GenerateKey(rand.Reader, 2048) }\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(t.TempDir(), "baseline.json")
	var out, errOut bytes.Buffer
	if c := run([]string{"scan", dir, "--write-baseline", base, "--fail-on", "critical"}, &out, &errOut); c != exitOK {
		t.Fatalf("writing the baseline: exit %d: %s", c, errOut.String())
	}
	if c := run([]string{"scan", dir, "--baseline", base, "--fail-on", "critical", "--format", "sarif"}, &out, &errOut); c != exitOK {
		t.Fatalf("known findings only: exit %d: %s", c, errOut.String())
	}
	if !strings.Contains(out.String(), `"baselineState": "unchanged"`) {
		t.Error("SARIF lacks baselineState unchanged")
	}
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if c := run([]string{"scan", dir, "--baseline", base, "--fail-on", "critical"}, &out, &errOut); c != exitFindings {
		t.Fatalf("new finding: exit %d", c)
	}
	if !strings.Contains(out.String(), "new finding") || !strings.Contains(out.String(), "(in baseline)") {
		t.Errorf("text report: %s", out.String())
	}
	if c := run([]string{"scan", dir, "--baseline", filepath.Join(dir, "missing.json")}, &out, &errOut); c != exitError {
		t.Errorf("missing baseline: exit %d", c)
	}
}

func TestScanTests(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"app/main.py":        "import hashlib\nhashlib.sha384(b'x')\n",
		"tests/test_main.py": "import hashlib\nhashlib.md5(b'x')\n",
		"pkg/util_test.go":   "package pkg\nimport \"crypto/md5\"\nvar _ = md5.Sum(nil)\n",
	})
	scan := func(args ...string) scanOut {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(append([]string{"scan", dir, "--format", "json"}, args...), &out, &errOut); code != exitOK {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		var res scanOut
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := scan(); len(res.Findings) != 0 {
		t.Errorf("default scan reads test code: %+v", res.Findings)
	}
	res := scan("--tests")
	if res.Grade != "A+" || len(res.Findings) != 2 {
		t.Fatalf("--tests: grade %s, findings %+v", res.Grade, res.Findings)
	}
	for _, f := range res.Findings {
		if !f.Suppressed {
			t.Errorf("%s in test code is graded", f.Location.Path)
		}
	}
	//no default ignores: test code counts like any other code
	if res := scan("--no-default-ignores", "--tests"); res.Grade != "D" {
		t.Errorf("--no-default-ignores grade %s, want D", res.Grade)
	}
}

func TestScanStaged(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"app/new.py": "import hashlib\nhashlib.md5(b'x')\n",
		"app/old.py": "import hashlib\nhashlib.sha1(b'x')\n",
	})
	for _, args := range [][]string{{"init", "-q"}, {"add", "app/new.py"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", dir, "--staged", "--format", "json"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var res scanOut
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != "app/new.py" {
		t.Errorf("staged scan: %+v", res.Findings)
	}
	if code := run([]string{"scan", t.TempDir(), "--staged"}, &out, &errOut); code != exitError {
		t.Errorf("not a git repository: exit %d", code)
	}
}
