package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// weak on purpose: what fix must rewrite
const weakSite = "server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n"

func TestFixWriteNeedsGitOrBackup(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "etc", "site.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(weakSite), 0o644); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Dir(conf)
	var out, errb bytes.Buffer
	//not in git, no backup: refused, nothing changed
	if code := cmdFix([]string{etc, "--write"}, &out, &errb); code != exitError || !strings.Contains(errb.String(), "--backup") {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if b, _ := os.ReadFile(conf); string(b) != weakSite {
		t.Fatal("file changed without git or backup")
	}
	//a backup inside the fixed folder would be loaded by the server too
	errb.Reset()
	if code := cmdFix([]string{etc, "--write", "--backup", filepath.Join(etc, "bak")}, &out, &errb); code != exitError || !strings.Contains(errb.String(), "outside") {
		t.Fatalf("backup inside accepted: %d %s", code, errb.String())
	}
	//with a backup outside: the copy has the old text, the file the new one
	bak := filepath.Join(dir, "bak")
	errb.Reset()
	if code := cmdFix([]string{etc, "--write", "--backup", bak}, &out, &errb); code != exitOK {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(bak, "site.conf")); string(b) != weakSite {
		t.Fatalf("backup: %q", b)
	}
	if b, _ := os.ReadFile(conf); !strings.Contains(string(b), "TLSv1.2 TLSv1.3") {
		t.Fatalf("not fixed: %q", b)
	}
	//inside a git repository no backup is needed
	if err := os.WriteFile(conf, []byte(weakSite), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := cmdFix([]string{etc, "--write"}, &out, &errb); code != exitOK {
		t.Fatalf("in git: %d %s", code, errb.String())
	}
}
