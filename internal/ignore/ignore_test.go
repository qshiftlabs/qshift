package ignore

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// worktrees, submodules, split indexes and SHA-256 repositories keep their index elsewhere or in another form
func TestTrackedInOtherLayouts(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	run := func(dir string, args ...string) bool {
		c := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "protocol.file.allow=always", "-c", "commit.gpgsign=false"}, args...)...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Logf("git %v: %s", args, out)
		}
		return err == nil
	}
	repo := func(format string, options ...string) string {
		dir := t.TempDir()
		if !run(dir, "init", "-q", "--object-format="+format) {
			t.Skip("git too old")
		}
		for i := 0; i+1 < len(options); i += 2 {
			run(dir, "config", options[i], options[i+1])
		}
		long := strings.Repeat("x", 200)
		for _, f := range []string{"keys/a.py", "keys/" + long + "a.py", "keys/b.py"} {
			p := filepath.Join(dir, filepath.FromSlash(f))
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, []byte("x"), 0o644)
		}
		_ = os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("keys/\n"), 0o644)
		run(dir, "add", "-f", ".")
		run(dir, "commit", "-q", "-m", "x")
		_ = os.WriteFile(filepath.Join(dir, "keys", "new.py"), []byte("x"), 0o644)
		return dir
	}
	check := func(name, root, prefix string) {
		m := New(root)
		if m.Ignored(prefix+"keys", true) || m.Ignored(prefix+"keys/a.py", false) || m.Ignored(prefix+"keys/b.py", false) {
			t.Errorf("%s: a tracked file is ignored", name)
		}
		if !m.Ignored(prefix+"keys/new.py", false) {
			t.Errorf("%s: a new file in an ignored folder is not ignored", name)
		}
	}
	plain := repo("sha1")
	check("plain", plain, "")
	check("version 4", repo("sha1", "index.version", "4"), "")
	check("sha256", repo("sha256"), "")
	split := repo("sha1")
	run(split, "update-index", "--split-index")
	check("split", split, "")
	tree := filepath.Join(t.TempDir(), "wt")
	if run(plain, "worktree", "add", "-q", tree, "-b", "other") {
		_ = os.WriteFile(filepath.Join(tree, "keys", "new.py"), []byte("x"), 0o644)
		check("worktree", tree, "")
	}
	parent := repo("sha1")
	if run(parent, "submodule", "--quiet", "add", plain, "sub") {
		_ = os.WriteFile(filepath.Join(parent, "sub", "keys", "new.py"), []byte("x"), 0o644)
		check("submodule from above", parent, "sub/")
		check("submodule itself", filepath.Join(parent, "sub"), "")
	}
}
