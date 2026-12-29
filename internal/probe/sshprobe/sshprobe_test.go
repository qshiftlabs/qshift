package sshprobe

import (
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/grade"
	"github.com/qshiftlabs/qshift/internal/model"
)

func kexInit(lists ...string) []byte {
	p := []byte{msgKexInit}
	p = append(p, make([]byte, 16)...)
	for i := 0; i < 10; i++ {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		p = binary.BigEndian.AppendUint32(p, uint32(len(s)))
		p = append(p, s...)
	}
	p = append(p, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	pad := 8 - (len(p)+5)%8
	if pad < 4 {
		pad += 8
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(len(p)+pad+1))
	pkt = append(pkt, byte(pad))
	pkt = append(pkt, p...)
	return append(pkt, make([]byte, pad)...)
}

func fakeServer(t *testing.T, greeting string, pkt []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(greeting))
			_, _ = c.Write(pkt)
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	return ln.Addr().String()
}

func ids(r *Result) []string {
	var out []string
	for _, f := range r.Findings() {
		out = append(out, f.RuleID)
	}
	return out
}

func TestProbeAndGrade(t *testing.T) {
	cases := []struct {
		name string
		kex  string
		host string
		mac  string
		want []string
		not  []string
	}{
		{"old", "curve25519-sha256,diffie-hellman-group14-sha1,ext-info-s", "ssh-rsa,rsa-sha2-512", "hmac-md5,hmac-sha1,hmac-sha2-256",
			[]string{"ssh-no-pq-kex", "ssh-weak-kex", "ssh-weak-hostkey-alg", "ssh-hostkey-classic", "ssh-weak-mac", "ssh-legacy-mac"}, []string{"ssh-pq-kex-below-cnsa2"}},
		{"openssh10", "mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519", "hmac-sha2-256-etm@openssh.com",
			[]string{"ssh-pq-kex-below-cnsa2", "ssh-hostkey-classic"}, []string{"ssh-no-pq-kex", "ssh-weak-mac", "ssh-legacy-mac", "ssh-weak-kex"}},
		{"cnsa2", "mlkem1024nistp384-sha384", "ssh-mldsa87", "hmac-sha2-512-etm@openssh.com",
			[]string{"ssh-pq-kex-cnsa2"}, []string{"ssh-hostkey-classic", "ssh-no-pq-kex"}},
		{"openssh10.6 hybrid host key", "mlkem768x25519-sha256", "ssh-mldsa44-ed25519,ssh-ed25519", "hmac-sha2-512-etm@openssh.com",
			[]string{"ssh-pq-kex-below-cnsa2"}, []string{"ssh-hostkey-classic"}},
		{"openssh10.7 hybrid host key", "mlkem768x25519-sha256", "ssh-mldsa87-p384,ecdsa-sha2-nistp384", "hmac-sha2-512-etm@openssh.com",
			[]string{"ssh-pq-kex-below-cnsa2"}, []string{"ssh-hostkey-classic"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pkt := kexInit(c.kex, c.host, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", c.mac, c.mac, "none", "none")
			addr := fakeServer(t, "a pre-banner line\r\nSSH-2.0-OpenSSH_test\r\n", pkt)
			r, err := Probe(addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if r.Banner != "SSH-2.0-OpenSSH_test" || strings.Join(r.Kex, ",") != c.kex {
				t.Fatalf("got %+v", r)
			}
			got := ids(r)
			for _, w := range c.want {
				if !slices.Contains(got, w) {
					t.Errorf("findings %v, want %s", got, w)
				}
			}
			for _, n := range c.not {
				if slices.Contains(got, n) {
					t.Errorf("findings %v, did not want %s", got, n)
				}
			}
		})
	}
}

func TestHostKeysWait(t *testing.T) {
	r := &Result{Kex: []string{"mlkem768x25519-sha256"}, HostKeys: []string{"ssh-ed25519"}, MACs: []string{"hmac-sha2-512-etm@openssh.com"}}
	fs := r.Findings()
	for _, f := range fs {
		if f.RuleID == "ssh-hostkey-classic" && f.WaitingOn != WaitSSHSoftware {
			t.Errorf("host key finding does not wait: %+v", f)
		}
	}
	if s := grade.Summarize(grade.ProfileCNSA2, fs); s.Grade != "A" || s.Counts.Waiting != 1 {
		t.Errorf("current OpenSSH graded %s %+v, want A with 1 waiting", s.Grade, s.Counts)
	}
}

func TestStandardNamesFirst(t *testing.T) {
	r := &Result{Kex: []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"}, HostKeys: []string{"ssh-ed25519"}}
	for _, f := range r.Findings() {
		if f.RuleID == "ssh-pq-kex-below-cnsa2" && f.Algorithm != "mlkem768x25519-sha256" {
			t.Errorf("algorithm %q, want only the ML-KEM method", f.Algorithm)
		}
	}
	r.Kex = []string{"sntrup761x25519-sha512", "curve25519-sha256"}
	for _, f := range r.Findings() {
		if f.RuleID == "ssh-pq-kex-below-cnsa2" && f.Algorithm != "sntrup761x25519-sha512" {
			t.Errorf("algorithm %q", f.Algorithm)
		}
	}
}

func TestProbeNotSSH(t *testing.T) {
	addr := fakeServer(t, "HTTP/1.1 400 Bad Request\r\n\r\n", nil)
	if _, err := Probe(addr, time.Second); err == nil {
		t.Fatal("want an error for a server that does not speak SSH")
	}
}

func TestParseKexInitShort(t *testing.T) {
	if _, err := parseKexInit([]byte{msgKexInit, 1, 2}); err == nil {
		t.Error("want an error")
	}
	p := append([]byte{msgKexInit}, make([]byte, 16)...)
	p = binary.BigEndian.AppendUint32(p, 1000)
	if _, err := parseKexInit(p); err == nil {
		t.Error("want an error for a list longer than the packet")
	}
}

func TestStockOpenSSHMACs(t *testing.T) {
	//OpenSSH 10 default MAC list: below profile, not weak today
	macs := "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
	r := &Result{MACs: strings.Split(macs, ",")}
	for _, f := range r.Findings() {
		if f.RuleID == "ssh-weak-mac" {
			t.Errorf("stock MACs graded weak: %+v", f)
		}
		if f.RuleID == "ssh-legacy-mac" && f.Level != model.LevelMedium {
			t.Errorf("legacy MAC level %s", f.Level)
		}
	}
}

func TestProbeEndlessBanner(t *testing.T) {
	//a server that sends a line without an end must not make the probe read it all
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		chunk := make([]byte, 64<<10)
		for i := range chunk {
			chunk[i] = 'A'
		}
		for i := 0; i < 64; i++ {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	if _, err := Probe(ln.Addr().String(), 3*time.Second); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("want a banner too long error, got %v", err)
	}
}
