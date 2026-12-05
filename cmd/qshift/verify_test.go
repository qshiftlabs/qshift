package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/attest"
)

func TestVerifyReleaseVersionAndNothingChecked(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	sk, _ := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	keyFile := filepath.Join(dir, "test.pub")
	os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())+"\n"), 0o644)
	info := []byte("qshift v0.2.0\n")
	h := sha256.Sum256(info)
	sums := hex.EncodeToString(h[:]) + "  qshift_v0.2.0.txt\n" + strings.Repeat("0", 64) + "  qshift_linux_amd64.tar.gz\n"
	env, err := attest.SignChecksums(seed, []byte(sums))
	if err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "checksums.txt.sig")
	os.WriteFile(sig, env, 0o644)

	old := version
	defer func() { version = old }()
	version = "0.3.1"
	var out, errOut bytes.Buffer
	code := run([]string{"verify", sig, "--key", keyFile}, &out, &errOut)
	text := out.String()
	if code != exitFindings || !strings.Contains(text, "Release v0.2.0") || !strings.Contains(text, "older than the qshift you run") || !strings.Contains(text, "Nothing checked") || strings.Contains(text, "qshift_v0.2.0.txt") {
		t.Errorf("nothing next to the signature: exit %d\n%s%s", code, text, errOut.String())
	}

	version = "dev"
	os.WriteFile(filepath.Join(dir, "qshift_v0.2.0.txt"), info, 0o644)
	out.Reset()
	code = run([]string{"verify", sig, "--key", keyFile}, &out, &errOut)
	text = out.String()
	if code != exitOK || strings.Contains(text, "older") || !strings.Contains(text, "1 download matches") {
		t.Errorf("version file next to the signature: exit %d\n%s", code, text)
	}
}

func TestVerifyHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"verify", "-h"}, &out, &errOut); code != exitOK {
		t.Errorf("verify -h: exit %d", code)
	}
}

func TestNewerVersion(t *testing.T) {
	cases := []struct {
		running, other string
		want           bool
	}{
		{"0.3.0", "v0.2.0", true},
		{"0.2.0", "v0.2.0", false},
		{"0.2.0", "v0.10.0", false},
		{"1.0.0", "v0.9.9", true},
		{"dev", "v0.1.0", false},
		{"0.2.0-rc.1", "v0.1.0", true},
	}
	for _, c := range cases {
		if got := NewerVersion(c.running, c.other); got != c.want {
			t.Errorf("NewerVersion(%q, %q) = %v", c.running, c.other, got)
		}
	}
}
