package tlsprobe

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// front passes connections on to a server; drop says which ones are reset instead
func front(t *testing.T, to string, drop func(open int32, first []byte) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var open atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				n := open.Add(1)
				defer open.Add(-1)
				first := make([]byte, 4096)
				k, err := c.Read(first)
				if err != nil {
					return
				}
				if drop(n, first[:k]) {
					c.(*net.TCPConn).SetLinger(0)
					return
				}
				//long enough that the tests overlap
				time.Sleep(20 * time.Millisecond)
				s, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer s.Close()
				s.Write(first[:k])
				go func() {
					io.Copy(s, c)
					s.Close()
				}()
				io.Copy(c, s)
			}()
		}
	}()
	return ln.Addr().String()
}

// a server behind a limit of connections gives the same result as without it
func TestConnectionLimit(t *testing.T) {
	to := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS10})
	res, err := Probe(front(t, to, func(open int32, _ []byte) bool { return open > 2 }), Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Versions, ","); got != "TLS 1.0,TLS 1.1,TLS 1.2,TLS 1.3" {
		t.Errorf("versions %s, notes %v", got, res.Notes)
	}
	if res.AES256 == nil || !*res.AES256 {
		t.Errorf("AES-256 %v", res.AES256)
	}
}

func TestSettleResets(t *testing.T) {
	reset := errors.New("read: connection reset by peer")
	hellos := make([]hello, 3)
	replies, errs := make([]reply, 3), []error{nil, reset, reset}
	calls := 0
	if !settleResets(hellos, replies, errs, func(hello) (reply, error) { calls++; return reply{}, reset }) || calls != 9 {
		t.Errorf("a test that worked before is cut off too: %d calls", calls)
	}
	calls = 0
	if settleResets(hellos, replies, errs, func(hello) (reply, error) {
		if calls++; calls == 3 {
			return reply{}, nil
		}
		return reply{}, reset
	}) {
		t.Error("the server refuses by closing, that is settled")
	}
	errs = []error{nil, reset, nil}
	if settleResets(hellos, replies, errs, func(hello) (reply, error) { return reply{version: VersionTLS10}, nil }) || errs[1] != nil || replies[1].version != VersionTLS10 {
		t.Errorf("the second answer counts: %v %+v", errs, replies)
	}
}

// hellos without a key share are refused, normal clients get through
func TestNormalClientOnly(t *testing.T) {
	to := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13})
	emptyShare := []byte{0, 51, 0, 2, 0, 0}
	res, err := Probe(front(t, to, func(_ int32, first []byte) bool { return bytes.Contains(first, emptyShare) }), Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Versions, "TLS 1.3") {
		t.Errorf("versions %v", res.Versions)
	}
	for _, f := range res.Findings(time.Now()) {
		if f.RuleID == "tls-no-tls13" {
			t.Errorf("%s: %s", f.RuleID, f.Description)
		}
	}
}

func TestWarningAlert(t *testing.T) {
	warning := []byte{recordAlert, 3, 1, 0, 2, 1, 112}
	body := append([]byte{3, 1}, make([]byte, 32)...)
	body = append(body, 0, 0xc0, 0x13, 0)
	hs := append([]byte{msgServerHello, 0, 0, byte(len(body))}, body...)
	record := binary.BigEndian.AppendUint16([]byte{recordHandshake, 3, 1}, uint16(len(hs)))
	r, err := readReply(bytes.NewReader(slices.Concat(warning, record, hs)))
	if err != nil || r.alert || r.version != VersionTLS10 {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := readReply(bytes.NewReader([]byte{recordAlert, 3, 1, 0, 2, 2, 40})); err != nil || !r.alert {
		t.Errorf("fatal alert: %+v %v", r, err)
	}
}

// a server that never answers is given up early
func TestSilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	start := time.Now()
	if _, err := Probe(ln.Addr().String(), Options{Timeout: 300 * time.Millisecond}); err == nil {
		t.Fatal("no error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestLongBERLength(t *testing.T) {
	msg := []byte{0x30, 0x84, 0, 0, 0, 0x10, 2, 1, 1, 0x78, 0x84, 0, 0, 0, 7, 0x0a, 1, 0, 4, 0, 4, 0}
	body, err := berRead(bytes.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, err := berNext(body)
	if err != nil {
		t.Fatal(err)
	}
	if it, _, err := berNext(rest); err != nil || it.tag != 0x78 {
		t.Errorf("%+v %v", it, err)
	}
}
