package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportsDoNotFollowLinksInTheScannedFolder(t *testing.T) {
	base := t.TempDir()
	repo, out := filepath.Join(base, "repo"), filepath.Join(base, "out")
	writeFiles(t, base, map[string]string{"repo/a.py": "import hashlib\nhashlib.md5(b'x')\n", "mine.txt": "keep\n", "out/x": ""})
	mine := filepath.Join(base, "mine.txt")
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, name); err != nil {
			t.Skip("no links here:", err)
		}
	}
	link(mine, filepath.Join(repo, "report.html"))
	link(filepath.Join(base, "new.txt"), filepath.Join(repo, "dangling.json"))
	link(out, filepath.Join(repo, "reports"))
	link(repo, filepath.Join(base, "repolink"))
	link(out, filepath.Join(base, "outlink"))
	cases := []struct {
		root, flag, path string
		ok               bool
	}{
		{repo, "--html", filepath.Join(repo, "report.html"), false},
		{repo, "--json", filepath.Join(repo, "dangling.json"), false},
		{repo, "--cbom", filepath.Join(repo, "reports", "c.json"), false},
		{repo, "--write-baseline", filepath.Join(repo, "report.html"), false},
		{filepath.Join(base, "repolink"), "--html", filepath.Join(repo, "report.html"), false},
		{repo, "--sarif", filepath.Join(base, "repolink", "report.html"), false},
		//a link outside the scanned folder is the user's own
		{repo, "--html", filepath.Join(base, "outlink", "r.html"), true},
		{repo, "--html", filepath.Join(repo, "plain.html"), true},
		{filepath.Join(base, "repolink"), "--html", filepath.Join(base, "repolink", "plain2.html"), true},
	}
	for _, c := range cases {
		var o, e bytes.Buffer
		code := run([]string{"scan", c.root, c.flag, c.path}, &o, &e)
		_, err := os.Stat(c.path)
		if c.ok && (code != exitOK || err != nil) {
			t.Errorf("%s %s: exit %d, %v: %s", c.flag, c.path, code, err, e.String())
		}
		if !c.ok && (code != exitError || !strings.Contains(e.String(), "is a link in the scanned folder")) {
			t.Errorf("%s %s: exit %d: %s", c.flag, c.path, code, e.String())
		}
	}
	if b, _ := os.ReadFile(mine); string(b) != "keep\n" {
		t.Errorf("the link target was written: %q", b)
	}
	if _, err := os.Stat(filepath.Join(base, "new.txt")); err == nil {
		t.Error("a dangling link was followed")
	}
}
