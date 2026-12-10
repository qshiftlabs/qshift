package deps

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestOSPackages(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	write("var/lib/dpkg/status", `Package: openssl
Status: install ok installed
Version: 3.0.15-1~deb12u1

Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.15-1~deb12u1

Package: openssh-client
Status: install ok installed
Version: 1:9.2p1-2+deb12u3

Package: openssh-server
Status: deinstall ok config-files
Version: 1:8.4p1-5

Package: zlib1g
Status: install ok installed
Version: 1:1.2.13.dfsg-1
`)
	write("distroless/var/lib/dpkg/status.d/libssl3t64", "Package: libssl3t64\nVersion: 3.5.4-1~deb13u1\n")
	write("distroless/var/lib/dpkg/status.d/libssl3t64.md5sums", "abc  usr/lib/x\n")
	write("alpine/lib/apk/db/installed", "C:Q1abc=\nP:libcrypto3\nV:3.3.2-r0\no:openssl\n\nP:openssh\nV:10.0_p1-r1\n\nP:musl\nV:1.2.5-r0\n")
	fs, _, err := Scan(root, nil, Options{Now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Location.Path+" "+f.RuleID+" "+f.Algorithm+" | "+f.Snippet)
	}
	sort.Strings(got)
	want := []string{
		"alpine/lib/apk/db/installed dep-c-openssl libcrypto3 3.3.2 | libcrypto3 3.3.2-r0 (installed)",
		"alpine/lib/apk/db/installed dep-os-openssh-ok openssh 10.0 | openssh 10.0_p1-r1 (installed)",
		"distroless/var/lib/dpkg/status.d/libssl3t64 dep-c-openssl-ok libssl3t64 3.5.4 | libssl3t64 3.5.4-1~deb13u1 (installed)",
		"var/lib/dpkg/status dep-c-openssl openssl 3.0.15 | openssl 3.0.15-1~deb12u1 (installed)",
		"var/lib/dpkg/status dep-os-openssh openssh-client 9.2 | openssh-client 1:9.2p1-2+deb12u3 (installed)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, f := range fs {
		if f.RuleID == "dep-end-of-support" {
			t.Errorf("distribution packages get no end-of-support finding: %s", f.Location.Path)
		}
	}
}

func TestDebUpstream(t *testing.T) {
	for in, want := range map[string]string{"1:9.2p1-2+deb12u3": "9.2p1", "3.0.15-1~deb12u1": "3.0.15", "3.5.0": "3.5.0", "2:1.0-1-2": "1.0-1"} {
		if got := debUpstream(in); got != want {
			t.Errorf("debUpstream(%s) = %s, want %s", in, got, want)
		}
	}
}
