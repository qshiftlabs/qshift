package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	cases := []struct{ in, scheme, addr string }{
		{"example.com", "tls", "example.com:443"},
		{"example.com:8443", "tls", "example.com:8443"},
		{"https://example.com/", "tls", "example.com:443"},
		{"tls://10.0.0.1:465", "tls", "10.0.0.1:465"},
		{"ssh://host", "ssh", "host:22"},
		{"SSH://host:2222", "ssh", "host:2222"},
		{"[::1]", "tls", "[::1]:443"},
		{"ssh://[::1]:2201", "ssh", "[::1]:2201"},
		{"smtp://mail.example.com", "smtp", "mail.example.com:25"},
		{"mail.example.com:587", "smtp", "mail.example.com:587"},
		{"imap://mail.example.com", "imap", "mail.example.com:143"},
		{"mail.example.com:110", "pop3", "mail.example.com:110"},
		{"tls://mail.example.com:25", "tls", "mail.example.com:25"},
		{"mail.example.com:993", "tls", "mail.example.com:993"},
		{"postgres://db.example.com", "postgres", "db.example.com:5432"},
		{"postgresql://db.example.com:6432", "postgres", "db.example.com:6432"},
		{"db.example.com:5432", "postgres", "db.example.com:5432"},
		{"ldap://dir.example.com", "ldap", "dir.example.com:389"},
		{"ldaps://dir.example.com", "tls", "dir.example.com:636"},
		{"ftp://files.example.com", "ftp", "files.example.com:21"},
		{"ftps://files.example.com", "tls", "files.example.com:990"},
		{"files.example.com:21", "ftp", "files.example.com:21"},
	}
	for _, c := range cases {
		got, err := parseTarget(c.in)
		if err != nil || got.scheme != c.scheme || got.addr != c.addr {
			t.Errorf("parseTarget(%q) = %+v, %v; want %s %s", c.in, got, err, c.scheme, c.addr)
		}
	}
	for _, bad := range []string{"gopher://host", "tls://:443", ""} {
		if _, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q): want an error", bad)
		}
	}
}

func TestProbeUnreachable(t *testing.T) {
	var out, errOut bytes.Buffer
	//port 1 on localhost is closed
	code := run([]string{"probe", "--timeout", "1s", "127.0.0.1:1"}, &out, &errOut)
	if code != exitError || errOut.Len() == 0 {
		t.Errorf("code %d, stderr %q", code, errOut.String())
	}
	if s := out.String(); strings.Contains(s, "Grade A") || !strings.Contains(s, "0 servers checked") || !strings.Contains(s, "No grade") {
		t.Errorf("a server that could not be checked was graded:\n%s", s)
	}
	if code := run([]string{"probe"}, &out, &errOut); code != exitError {
		t.Errorf("no target: code %d", code)
	}
}

// fakeSSH serves a banner with an escape sequence and a classic only KEXINIT
func fakeSSH(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var payload []byte
	payload = append(payload, 20)
	payload = append(payload, make([]byte, 16)...)
	for _, l := range []string{"curve25519-sha256", "ssh-ed25519", "aes256-ctr", "aes256-ctr", "hmac-sha2-512", "hmac-sha2-512", "none", "none", "", ""} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(l)))
		payload = append(payload, l...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (5+len(payload))%8 + 4
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	pkt = append(pkt, byte(pad))
	pkt = append(pkt, payload...)
	pkt = append(pkt, make([]byte, pad)...)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-Evil\x1b]0;owned\x07\x1b[2J\r\n"))
			c.Write(pkt)
			time.Sleep(100 * time.Millisecond)
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestProbeSummaryClean(t *testing.T) {
	addr := fakeSSH(t)
	var out, errOut bytes.Buffer
	code := run([]string{"probe", "--timeout", "2s", "ssh://" + addr}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("code %d, stderr %q", code, errOut.String())
	}
	if strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Errorf("control characters reach the terminal: %q", out.String())
	}
	if !strings.Contains(out.String(), "SSH-2.0-Evil") {
		t.Errorf("banner missing: %q", out.String())
	}
}

func TestProbeUnreachableBeatsFailOn(t *testing.T) {
	addr := fakeSSH(t)
	var out, errOut bytes.Buffer
	//the ssh server alone hits --fail-on critical (exit 1), the closed port makes it an error
	if code := run([]string{"probe", "--timeout", "2s", "--fail-on", "critical", "ssh://" + addr}, &out, &errOut); code != exitFindings {
		t.Fatalf("reachable only: code %d, stderr %q", code, errOut.String())
	}
	if code := run([]string{"probe", "--timeout", "2s", "--fail-on", "critical", "ssh://" + addr, "127.0.0.1:1"}, &out, &errOut); code != exitError {
		t.Errorf("with unreachable: code %d, want %d", code, exitError)
	}
}
