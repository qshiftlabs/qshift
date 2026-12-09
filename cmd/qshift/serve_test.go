package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPublicIP(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "1.1.1.1": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.20": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false,
		"64:ff9b::a00:1": false, "2002:a00:1::": false, "198.18.0.1": false, "255.255.255.255": false,
		"::7f00:1": false, "::a00:1": false, "::808:808": false, "192.88.99.1": false, "192.88.98.1": true,
	} {
		if got := publicIP(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicIP(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestGuardDialerRefusesLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := guardDialer()
	d.Timeout = time.Second
	_, err = d.Dial("tcp", ln.Addr().String())
	if !errors.Is(err, errNotPublic) {
		t.Fatalf("dial loopback: %v, want errNotPublic", err)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := parsePorts("443, 8443 ,22,")
	if err != nil || strings.Join(got, ",") != "443,8443,22" {
		t.Errorf("parsePorts = %v, %v", got, err)
	}
	for _, bad := range []string{"", " , ", "443,x", "0", "70000", "-1"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("parsePorts(%q) accepted", bad)
		}
	}
}

func TestServeFlags(t *testing.T) {
	t.Setenv("QSHIFT_PROBE_TOKEN", "0123456789abcdef0123456789abcdef")
	for _, args := range [][]string{{"--max", "-1"}, {"--max", "0"}, {"--ports", "443,abc"}, {"--timeout", "0s"}} {
		var out, errOut strings.Builder
		if code := cmdServe(args, &out, &errOut); code != exitError {
			t.Errorf("%v: exit %d, want %d", args, code, exitError)
		}
	}
}

func TestStopWith(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	d := stopWith(ctx, &net.Dialer{Timeout: time.Second})
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial before cancel: %v", err)
	}
	c.Close()
	cancel()
	if _, err := d.Dial("tcp", ln.Addr().String()); !errors.Is(err, context.Canceled) {
		t.Errorf("dial after cancel: %v", err)
	}
	//the guard still runs under it
	g := stopWith(context.Background(), guardDialer())
	if _, err := g.Dial("tcp", ln.Addr().String()); !errors.Is(err, errNotPublic) {
		t.Errorf("guard lost: %v", err)
	}
}

func TestValidHostname(t *testing.T) {
	for h, want := range map[string]bool{
		"example.com": true, "a-b.example.co.uk.": true, "localhost": false, "exa mple.com": false,
		"-a.com": false, "a..com": false, "évil.com": false, strings.Repeat("a", 64) + ".com": false,
	} {
		if got := validHostname(h); got != want {
			t.Errorf("validHostname(%q) = %v, want %v", h, got, want)
		}
	}
}

func TestServeProbe(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	_, port, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	const token = "0123456789abcdef0123456789abcdef"
	s := &probeServer{token: token, ports: []string{"443", port}, timeout: 2 * time.Second, slots: make(chan struct{}, 1), resolver: fakeDNS(t)}
	h := s.routes()
	call := func(target, auth string) (int, map[string]any) {
		req := httptest.NewRequest("GET", "/v1/probe?target="+url.QueryEscape(target), nil)
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body map[string]any
		json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	if code, _ := call("example.com", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code, _ := call("example.com", "wrong-wrong-wrong-wrong-wrong-wrong"); code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", code)
	}
	if code, b := call("example.com:25", token); code != http.StatusBadRequest || !strings.Contains(b["error"].(string), "port 25") {
		t.Errorf("port 25: %d %v", code, b)
	}
	for _, target := range []string{"127.0.0.1:" + port, "10.0.0.1", "[::1]", "169.254.169.254"} {
		if code, b := call(target, token); code != http.StatusBadRequest || !strings.Contains(b["error"].(string), "public internet") {
			t.Errorf("%s: %d %v", target, code, b)
		}
	}
	if code, _ := call("localhost", token); code != http.StatusBadRequest {
		t.Errorf("localhost: %d", code)
	}

	//a test server on loopback is reachable only with allow-private
	s.allowPrivate = true
	code, b := call("127.0.0.1:"+port, token)
	if code != http.StatusOK {
		t.Fatalf("allow-private: %d %v", code, b)
	}
	if b["grade"] == nil || b["profile"] != "cnsa2" || len(b["endpoints"].([]any)) != 1 {
		t.Errorf("result: %v", b)
	}

	//a trailing dot is dropped before SNI and the report
	code, b = call("loop.example.com.:"+port, token)
	if code != http.StatusOK {
		t.Fatalf("trailing dot: %d %v", code, b)
	}
	if b["root"] != "tls://loop.example.com:"+port {
		t.Errorf("root %v", b["root"])
	}

	//every slot taken
	for range cap(s.slots) {
		s.slots <- struct{}{}
	}
	if code, _ := call("127.0.0.1:"+port, token); code != http.StatusServiceUnavailable {
		t.Errorf("busy: %d", code)
	}
	//a check waits in line and runs when a slot comes free; /v1/load counts it meanwhile
	s.queueWait = 5 * time.Second
	go func() {
		time.Sleep(200 * time.Millisecond)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/v1/load", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		s.routes().ServeHTTP(rec, req)
		if got := strings.TrimSpace(rec.Body.String()); got != `{"ahead":0,"inLine":false,"max":1,"running":1,"waiting":1}` {
			t.Errorf("load %d %s", rec.Code, got)
		}
		<-s.slots
	}()
	if code, b := call("127.0.0.1:"+port, token); code != http.StatusOK {
		t.Errorf("queued: %d %v", code, b)
	}
	s.queueWait = 50 * time.Millisecond
	for len(s.slots) < cap(s.slots) {
		s.slots <- struct{}{}
	}
	if code, _ := call("127.0.0.1:"+port, token); code != http.StatusServiceUnavailable {
		t.Errorf("queue timeout: %d", code)
	}
	for len(s.slots) > 0 {
		<-s.slots
	}
}

func TestQueueWhere(t *testing.T) {
	var q queue
	a := q.join("ticket-aaaaaaaaaaaa")
	b := q.join("")
	c := q.join("ticket-cccccccccccc")
	if in, ahead, all := q.where("ticket-cccccccccccc"); !in || ahead != 2 || all != 3 {
		t.Errorf("c: %v %d %d", in, ahead, all)
	}
	if in, ahead, _ := q.where("ticket-aaaaaaaaaaaa"); !in || ahead != 0 {
		t.Errorf("a: %v %d", in, ahead)
	}
	q.leave(a)
	q.leave(b)
	if in, ahead, all := q.where("ticket-cccccccccccc"); !in || ahead != 0 || all != 1 {
		t.Errorf("c after: %v %d %d", in, ahead, all)
	}
	q.leave(c)
	if in, _, all := q.where("ticket-cccccccccccc"); in || all != 0 {
		t.Errorf("gone: %v %d", in, all)
	}
	if in, _, _ := q.where(""); in {
		t.Error("an empty ticket matched a check without one")
	}
}

// fakeDNS answers every A query with 127.0.0.1 and everything else with no records
func fakeDNS(t *testing.T) *net.Resolver {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			p := 12
			for p < n && q[p] != 0 {
				p += int(q[p]) + 1
			}
			p += 5
			if n < 12 || p > n {
				continue
			}
			qtype := int(q[p-4])<<8 | int(q[p-3])
			resp := append([]byte{}, q[0:2]...)
			resp = append(resp, 0x85, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
			resp = append(resp, q[12:p]...)
			if qtype == 1 {
				resp[7] = 1
				resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			}
			pc.WriteTo(resp, from)
		}
	}()
	addr := pc.LocalAddr().String()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", addr)
	}}
}

func TestServeNameToLoopback(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	_, port, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	const token = "0123456789abcdef0123456789abcdef"
	var logs strings.Builder
	s := &probeServer{token: token, ports: []string{port, "22"}, timeout: 2 * time.Second, slots: make(chan struct{}, 1), logTo: &logs, resolver: fakeDNS(t)}
	for _, target := range []string{"loop.example.com:" + port, "ssh://loop.example.com:" + port} {
		req := httptest.NewRequest("GET", "/v1/probe?target="+url.QueryEscape(target), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		var body map[string]string
		json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != http.StatusUnprocessableEntity || body["error"] != errProbeFailed {
			t.Errorf("%s: %d %v", target, rec.Code, body)
		}
	}
	//the real reason is only in the server log
	if !strings.Contains(logs.String(), "not on the public internet") {
		t.Errorf("log: %q", logs.String())
	}
}

func TestServeDeny(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	_, port, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	const token = "0123456789abcdef0123456789abcdef"
	s := &probeServer{token: token, ports: []string{port}, allowPrivate: true, timeout: 2 * time.Second, slots: make(chan struct{}, 1), resolver: fakeDNS(t)}
	call := func(target, deny string) int {
		req := httptest.NewRequest("GET", "/v1/probe?target="+url.QueryEscape(target), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if deny != "" {
			req.Header.Set("X-Qshift-Deny", deny)
		}
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		return rec.Code
	}
	//an address given directly, and a name that resolves into a listed range
	if code := call("127.0.0.1:"+port, "127.0.0.1"); code != http.StatusForbidden {
		t.Errorf("listed address: %d", code)
	}
	if code := call("loop.example.com:"+port, "203.0.113.0/24, 127.0.0.0/8"); code != http.StatusForbidden {
		t.Errorf("name into a listed range: %d", code)
	}
	if code := call("ssh://loop.example.com:"+port, "127.0.0.0/8"); code != http.StatusForbidden {
		t.Errorf("ssh into a listed range: %d", code)
	}
	if code := call("loop.example.com:"+port, "203.0.113.0/24,2001:db8::/32"); code != http.StatusOK {
		t.Errorf("not listed: %d", code)
	}
	if code := call("loop.example.com:"+port, "not-an-address"); code != http.StatusBadRequest {
		t.Errorf("bad entry: %d", code)
	}
	if _, err := parseDeny(strings.Repeat("1.2.3.4,", maxDeny+1)); err == nil {
		t.Error("no limit on entries")
	}
	if p, err := parseDeny("::ffff:10.0.0.1"); err != nil || !p[0].Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("mapped address: %v %v", p, err)
	}
}

func TestServeInfo(t *testing.T) {
	s := &probeServer{token: "x", ports: []string{"443", "22"}, operator: "https://qshiftlabs.com/check", contact: "hello@qshiftlabs.com"}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	b := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(b, `href="https://qshiftlabs.com/check"`) || !strings.Contains(b, "mailto:hello@qshiftlabs.com") || !strings.Contains(b, "ports 443, 22") {
		t.Errorf("%d %s", rec.Code, b)
	}
	s.operator, s.contact = "<b>x</b>", ""
	rec = httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if b := rec.Body.String(); strings.Contains(b, "<b>x") || strings.Contains(b, "Leave my servers out") {
		t.Errorf("not escaped or contact shown: %s", b)
	}
	rec = httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest("GET", "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("/other: %d", rec.Code)
	}
}

func TestServeHosts(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	_, port, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	const token = "0123456789abcdef0123456789abcdef"
	s := &probeServer{token: token, ports: []string{port}, hostsPort: port, timeout: 2 * time.Second, slots: make(chan struct{}, 1), resolver: fakeDNS(t)}
	call := func(hosts, deny string) (int, map[string]any) {
		req := httptest.NewRequest("GET", "/v1/hosts?hosts="+url.QueryEscape(hosts), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if deny != "" {
			req.Header.Set("X-Qshift-Deny", deny)
		}
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		var body map[string]any
		json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}
	if code, _ := call("127.0.0.1", ""); code != http.StatusBadRequest {
		t.Errorf("an address: %d", code)
	}
	if code, _ := call("", ""); code != http.StatusBadRequest {
		t.Errorf("no hosts: %d", code)
	}
	var many []string
	for i := range maxPageHosts + 1 {
		many = append(many, fmt.Sprintf("h%d.example.com", i))
	}
	if code, _ := call(strings.Join(many, ","), ""); code != http.StatusBadRequest {
		t.Errorf("too many: %d", code)
	}
	//without allow-private a name on loopback is refused, with only the generic reason
	code, b := call("loop.example.com", "")
	hs, _ := b["hosts"].([]any)
	if code != http.StatusOK || len(hs) != 1 || hs[0].(map[string]any)["error"] != "no TLS answer on port "+port {
		t.Errorf("private: %d %v", code, b)
	}
	s.allowPrivate = true
	code, b = call("loop.example.com,Loop.example.com.", "")
	hs, _ = b["hosts"].([]any)
	if code != http.StatusOK || len(hs) != 1 {
		t.Fatalf("allow-private: %d %v", code, b)
	}
	got := hs[0].(map[string]any)
	if got["host"] != "loop.example.com" || got["version"] != "TLS 1.3" || got["group"] != "X25519MLKEM768" || got["pq"] != true {
		t.Errorf("handshake: %v", got)
	}
	_, b = call("loop.example.com", "127.0.0.0/8")
	if e := b["hosts"].([]any)[0].(map[string]any)["error"]; e != "not checked: its owner opted out" {
		t.Errorf("deny: %v", b)
	}
}
