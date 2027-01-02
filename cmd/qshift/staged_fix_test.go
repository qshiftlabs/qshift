package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// --staged judges what the commit will hold, not what is in the folder
func TestStagedContent(t *testing.T) {
	top := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", top}, args...)...).CombinedOutput(); err != nil {
			t.Skipf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	const weak, good = "import hashlib\nx = hashlib.md5(b'1')\n", "x = 1\n"
	put(t, top, "a/weak.py", weak)
	put(t, top, "a/good.py", good)
	gone := put(t, top, "a/gone.py", weak)
	put(t, top, "a/testdata/old.py", weak)
	put(t, top, "a/pom.xml", "<project><properties><bc.version>1.70</bc.version></properties></project>")
	bc := func(v string) string {
		return "<project><!-- " + v + " --><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version></dependency></dependencies></project>"
	}
	put(t, top, "a/m/pom.xml", bc("1"))
	git("add", ".")
	put(t, top, "a/m/pom.xml", bc("2"))
	put(t, top, "a/testdata/old.py", good)
	put(t, top, "a/weak.py", good)
	put(t, top, "a/good.py", weak)
	os.Remove(gone)
	for _, root := range []string{top, filepath.Join(top, "a")} {
		var out, errOut bytes.Buffer
		if code := run([]string{"scan", root, "--staged", "--fail-on", "high"}, &out, &errOut); code != exitFindings {
			t.Errorf("exit %d: %s%s", code, out.String(), errOut.String())
		}
		for name, want := range map[string]bool{"weak.py:2": true, "gone.py:2": true, "old.py": false, "bcprov-jdk18on 1.70": true, "good.py:": false} {
			if strings.Contains(out.String(), name) != want {
				t.Errorf("%s in the report of %s: want %v\n%s", name, root, want, out.String())
			}
		}
	}
}

func TestFixFilesAndBackup(t *testing.T) {
	dir := t.TempDir()
	const old = "ssl_protocols TLSv1 TLSv1.2;\n"
	one := put(t, dir, "conf/a.conf", "\xef\xbb\xbf"+old)
	put(t, dir, "conf/b.conf", old)
	backup := filepath.Join(dir, "backup")
	call := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := run(append([]string{"fix"}, args...), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := call(one, "--write", "--backup", backup); code != exitOK || !strings.Contains(out, "in 1 file") {
		t.Fatalf("one file: %d %s", code, out)
	}
	if b, _ := os.ReadFile(one); string(b) != "\xef\xbb\xbfssl_protocols TLSv1.2 TLSv1.3;\n" {
		t.Errorf("with a mark: %q", b)
	}
	//the copy of the first run stays
	put(t, dir, "conf/a.conf", "ssl_protocols TLSv1;\n")
	if code, out := call(one, "--write", "--backup", backup); code != exitError || !strings.Contains(out, "earlier copy") {
		t.Errorf("second run: %d %s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(backup, "a.conf")); string(b) != "\xef\xbb\xbf"+old {
		t.Errorf("backup: %q", b)
	}
	wide := []byte{0xff, 0xfe}
	for _, c := range []byte(old) {
		wide = append(wide, c, 0)
	}
	put(t, dir, "conf/w.conf", string(wide))
	if _, out := call(filepath.Join(dir, "conf")); !strings.Contains(out, "w.conf:1") || !strings.Contains(out, "not in UTF-8") {
		t.Errorf("UTF-16: %s", out)
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(filepath.Join(dir, "conf"), link) == nil {
		if code, out := call(filepath.Join(dir, "conf"), "--write", "--backup", filepath.Join(link, "new")); code != exitError || !strings.Contains(out, "outside") {
			t.Errorf("backup through a link: %d %s", code, out)
		}
	}
}

// a module is judged with the parent build file of the index too, and a staged file in a folder named vectors is read
func TestStagedParents(t *testing.T) {
	top := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", top}, args...)...).CombinedOutput(); err != nil {
			t.Skipf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	props := func(v string) string { return "bcVersion=" + v + "\n" }
	const use = "dependencies { implementation \"org.bouncycastle:bcprov-jdk18on:$bcVersion\" }\n"
	put(t, top, "gradle.properties", props("1.70"))
	git("add", ".")
	git("-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "a")
	put(t, top, "m/build.gradle", use)
	put(t, top, "vectors/load.py", "x = 1\n")
	put(t, top, "vectors/app.conf", "ssl_protocols TLSv1;\n")
	git("add", ".")
	put(t, top, "gradle.properties", props("1.84"))
	put(t, top, "m/gradle.properties", props("1.85"))
	put(t, top, "vectors/app.conf", "ssl_protocols TLSv1.3;\n")
	var out, errOut bytes.Buffer
	run([]string{"scan", top, "--staged"}, &out, &errOut)
	for _, want := range []string{"bcprov-jdk18on 1.70", "app.conf:1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s is missing: %s%s", want, out.String(), errOut.String())
		}
	}
}

// --staged works in the middle of a merge with a conflict in a build file, and keeps a staged file deleted later
func TestStagedInMerge(t *testing.T) {
	top := t.TempDir()
	git := func(fail bool, args ...string) {
		t.Helper()
		all := append([]string{"-C", top, "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.Command("git", all...).CombinedOutput(); (err != nil) != fail {
			t.Skipf("git %v: %v %s", args, err, out)
		}
	}
	git(false, "init", "-q", "-b", "one")
	put(t, top, "gradle.properties", "v=1\n")
	git(false, "add", ".")
	git(false, "commit", "-q", "-m", "a")
	git(false, "checkout", "-q", "-b", "two")
	put(t, top, "gradle.properties", "v=2\n")
	git(false, "commit", "-q", "-a", "-m", "b")
	git(false, "checkout", "-q", "one")
	put(t, top, "gradle.properties", "v=3\n")
	git(false, "commit", "-q", "-a", "-m", "c")
	git(true, "merge", "two")
	gone := put(t, top, "vectors/a.py", "import hashlib\nx = hashlib.md5(b'1')\n")
	git(false, "add", "vectors")
	os.RemoveAll(filepath.Dir(gone))
	var out, errOut bytes.Buffer
	run([]string{"scan", top, "--staged"}, &out, &errOut)
	if !strings.Contains(out.String(), "a.py:2") {
		t.Errorf("%s%s", out.String(), errOut.String())
	}
}

// one file that only its folder tells the kind of, and a link to it
func TestFixOneSite(t *testing.T) {
	dir := t.TempDir()
	site := put(t, dir, "nginx/sites-available/example.com", "server {\n  ssl_protocols TLSv1;\n}\n")
	link := filepath.Join(dir, "site")
	files := []string{site}
	if os.Symlink(site, link) == nil {
		files = append(files, link)
	}
	for _, f := range files {
		for _, cmd := range []string{"fix", "scan"} {
			var out, errOut bytes.Buffer
			run([]string{cmd, f}, &out, &errOut)
			if !strings.Contains(out.String(), "example.com:2") {
				t.Errorf("%s %s: %s%s", cmd, f, out.String(), errOut.String())
			}
		}
	}
}

func TestHelpAndUnknownKind(t *testing.T) {
	for _, c := range []string{"scan", "probe", "fix", "logs", "deadlines", "explain", "diff", "verify"} {
		var out, errOut bytes.Buffer
		if code := run([]string{c, "-h"}, &out, &errOut); code != exitOK {
			t.Errorf("%s -h: exit %d %s", c, code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"deadlines", "--kind", "foo"}, &out, &errOut); code != exitError || !strings.Contains(errOut.String(), "requirement") {
		t.Errorf("unknown kind: %d %s", code, errOut.String())
	}
}

func TestProbeNamesWhatFailed(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"probe", "127.0.0.1:1", "--format", "json"}, &out, &errOut)
	if !strings.Contains(out.String(), "not checked: tls://127.0.0.1:1") {
		t.Errorf("%s", out.String())
	}
}
