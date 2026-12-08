package ignore

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMatcher(t *testing.T) {
	top := t.TempDir()
	os.MkdirAll(filepath.Join(top, ".git", "info"), 0o755)
	write(t, top, ".git/info/exclude", "local-notes.txt\n")
	write(t, top, ".gitignore", "# build output\n/dist/\n.wrangler/\n*.min.js\n!keep.min.js\nlogs/**\ndocs/**/draft.md\n\\#hash.txt\nbuild\n")
	write(t, top, "web/.gitignore", "generated/\n*.gen.ts\n/local.ts\n")

	cases := []struct {
		rel  string
		dir  bool
		want bool
	}{
		{"dist", true, true},
		{"dist", false, false},
		{"sub/dist", true, false},
		{"web/.wrangler", true, true},
		{"app/x.min.js", false, true},
		{"app/keep.min.js", false, false},
		{"logs/a/b.txt", false, true},
		{"logs", true, false},
		{"docs/draft.md", false, true},
		{"docs/a/b/draft.md", false, true},
		{"#hash.txt", false, true},
		{"src/build", true, true},
		{"local-notes.txt", false, true},
		{"web/generated", true, true},
		{"generated", true, false},
		{"web/api.gen.ts", false, true},
		{"api.gen.ts", false, false},
		{"web/local.ts", false, true},
		{"web/sub/local.ts", false, false},
		{"main.go", false, false},
		{".git", true, false},
	}
	m := New(top)
	for _, c := range cases {
		if got := m.Ignored(c.rel, c.dir); got != c.want {
			t.Errorf("Ignored(%q, dir=%v) = %v, want %v", c.rel, c.dir, got, c.want)
		}
	}

	//scanning a subfolder still applies the rules from the repository top
	sub := New(filepath.Join(top, "web"))
	if !sub.Ignored(".wrangler", true) || !sub.Ignored("x.min.js", false) || !sub.Ignored("local.ts", false) || sub.Ignored("app.ts", false) {
		t.Error("rules from above the scanned folder were not applied")
	}
}

func TestNoRepository(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", "out/\n")
	m := New(root)
	if !m.Ignored("out", true) || m.Ignored("src", true) {
		t.Error(".gitignore outside a repository was not applied")
	}
}

func TestTrackedFilesNotIgnored(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	write(t, root, "certs/server.key", "k")
	write(t, root, "build/keep.pem", "k")
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "x")
	write(t, root, ".gitignore", "*.key\nbuild/\n")
	write(t, root, "build/out.pem", "untracked")
	write(t, root, "local.key", "untracked")
	for _, v := range []string{"2", "3", "4"} {
		git("update-index", "--index-version", v)
		m := New(root)
		cases := []struct {
			rel  string
			dir  bool
			want bool
		}{
			{"certs/server.key", false, false},
			{"build", true, false},
			{"build/keep.pem", false, false},
			{"build/out.pem", false, true},
			{"local.key", false, true},
		}
		for _, c := range cases {
			if got := m.Ignored(c.rel, c.dir); got != c.want {
				t.Errorf("index v%s: Ignored(%s) = %v, want %v", v, c.rel, got, c.want)
			}
		}
	}
}

func TestByteOrderMark(t *testing.T) {
	rs := parse("\xef\xbb\xbf*.key\n", "")
	if len(rs) != 1 || !rs[0].match("a.key", "a.key") {
		t.Errorf("rule after a byte order mark: %+v", rs)
	}
}
