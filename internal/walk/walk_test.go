package walk

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
)

func write(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIgnoreCaseAndUnreadable(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.go"))
	write(t, filepath.Join(root, "Tests", "k.pem"))
	write(t, filepath.Join(root, "Vendor", "v.go"))
	write(t, filepath.Join(root, "locked", "b.go"))
	locked := filepath.Join(root, "locked")
	canLock := runtime.GOOS != "windows" && os.Getuid() != 0
	if canLock {
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(locked, 0o755)
	}

	var got, skipped []string
	err := Files(root, Options{IgnoreDirs: []string{"tests", "vendor"}, OnSkip: func(rel string, err error) { skipped = append(skipped, rel) }},
		func(p, rel string, d fs.DirEntry) error {
			got = append(got, rel)
			return nil
		})
	if err != nil {
		t.Fatalf("walk stopped: %v", err)
	}
	sort.Strings(got)
	want := []string{"a.go", "locked/b.go"}
	if canLock {
		want = []string{"a.go"}
		if len(skipped) != 1 || skipped[0] != "locked" {
			t.Errorf("skipped = %v, want [locked]", skipped)
		}
	}
	if len(got) != len(want) || got[0] != want[0] || (len(want) > 1 && got[1] != want[1]) {
		t.Errorf("files = %v, want %v", got, want)
	}
}

func TestReadErrorSkipped(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a.go"))
	write(t, filepath.Join(root, "b.go"))
	var skipped []string
	n := 0
	err := Files(root, Options{OnSkip: func(rel string, err error) { skipped = append(skipped, rel) }}, func(p, rel string, d fs.DirEntry) error {
		if rel == "a.go" {
			return &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
		n++
		return nil
	})
	if err != nil || n != 1 || len(skipped) != 1 || skipped[0] != "a.go" {
		t.Errorf("err %v, read %d, skipped %v", err, n, skipped)
	}
}

func TestListAndRead(t *testing.T) {
	root := t.TempDir()
	var want []string
	for _, d := range []string{"a", "a/b", "c", "c/d/e", "f"} {
		for _, n := range []string{"x.go", "y.pem"} {
			write(t, filepath.Join(root, filepath.FromSlash(d), n))
			want = append(want, d+"/"+n)
		}
	}
	write(t, filepath.Join(root, "skip", "z.go"))
	write(t, filepath.Join(root, "big.go"))
	os.WriteFile(filepath.Join(root, "big.go"), make([]byte, 3<<20), 0o644)
	want = append(want, "big.go")
	sort.Strings(want)
	list, err := List(root, Options{Exclude: func(rel string, dir bool) bool { return dir && rel == "skip" }})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range list {
		got = append(got, f.Rel)
	}
	if len(got) != len(want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("files = %v, want %v", got, want)
		}
	}
	var read, skipped []string
	Read(list, 2<<20, func(rel string, err error) { skipped = append(skipped, rel+": "+err.Error()) }, func(f File, content []byte) {
		if string(content) != "x" {
			t.Errorf("%s: content %q", f.Rel, content)
		}
		read = append(read, f.Rel)
	})
	if len(skipped) != 1 || skipped[0] != "big.go: larger than 2 MiB" {
		t.Errorf("skipped = %v", skipped)
	}
	if len(read) != len(want)-1 || !sort.StringsAreSorted(read) {
		t.Errorf("read = %v", read)
	}
	if _, err := List(filepath.Join(root, "missing"), Options{}); err == nil {
		t.Error("a missing root is an error")
	}
}

func TestBundledCrypto(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"src/secp256k1/include/secp256k1.h", "src/secp256k1/src/secp256k1.c", "src/main.c",
		"crypto/secp256k1/wrapper.go", "include/openssl/ssl.h", "deps/openssl/ssl/ssl_lib.c", "deps/openssl/crypto/evp/e.c"} {
		write(t, filepath.Join(root, filepath.FromSlash(f)))
	}
	var mu sync.Mutex
	var ignored []string
	files, err := List(root, Options{IgnoreDirs: []string{BundledCryptoDirs}, OnIgnoredDir: func(rel string) {
		mu.Lock()
		ignored = append(ignored, rel)
		mu.Unlock()
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.Rel)
	}
	sort.Strings(ignored)
	//a folder named like a library without its files (go-ethereum crypto/secp256k1, include/openssl) stays
	if strings.Join(got, " ") != "crypto/secp256k1/wrapper.go include/openssl/ssl.h src/main.c" || strings.Join(ignored, " ") != "deps/openssl src/secp256k1" {
		t.Errorf("files %v, ignored %v", got, ignored)
	}
}

func TestVersionedDirs(t *testing.T) {
	l := &lister{ignore: map[string]bool{}, versioned: true}
	for _, d := range []string{"curl-8.23.0", "boost_1_92_0", "openssl-3.5.1", "zlib-1.3.1", "protobuf-v25.1", "lz4-1.9.4-rc1"} {
		if !l.ignored(d) {
			t.Errorf("%s should be skipped", d)
		}
	}
	for _, d := range []string{"src", "v2", "api-v2", "python3.11", "sha1", "x509", "go1.24", "ssl-3", "release-notes"} {
		if l.ignored(d) {
			t.Errorf("%s should be scanned", d)
		}
	}
}
