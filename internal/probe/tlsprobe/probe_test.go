package tlsprobe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/model"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "probe.test"},
		DNSNames:     []string{"probe.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve runs a TLS server that completes handshakes and closes
func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	return serveOn(t, "127.0.0.1:0", cfg)
}

func serveOn(t *testing.T, addr string, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", addr, cfg)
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
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func ruleIDs(fs []model.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func groupNames(r *Result) []string {
	var n []string
	for _, g := range r.Groups {
		n = append(n, g.Name)
	}
	return n
}

func TestProbeGroups(t *testing.T) {
	cert := selfSigned(t)
	cases := []struct {
		name       string
		curves     []tls.CurveID
		minVer     uint16
		wantGroups []string
		wantRule   string
	}{
		{"classic", []tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS12, []string{"x25519", "secp256r1"}, "tls-no-pq-kex"},
		{"hybrid", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS12, []string{"X25519MLKEM768", "x25519"}, "tls-pq-kex-below-cnsa2"},
		{"cnsa2", []tls.CurveID{tls.MLKEM1024}, tls.VersionTLS13, []string{"MLKEM1024"}, "tls-pq-kex-cnsa2"},
		{"cnsa2 hybrid", []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}, tls.VersionTLS13, []string{"SecP384r1MLKEM1024", "secp384r1"}, "tls-pq-kex-cnsa2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: c.curves, MinVersion: c.minVer})
			now := time.Now()
			r, err := Probe(addr, Options{Timeout: 3 * time.Second, ServerName: "probe.test", Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if got := groupNames(r); !slices.Equal(got, c.wantGroups) {
				t.Errorf("groups %v, want %v", got, c.wantGroups)
			}
			ids := ruleIDs(r.Findings(now))
			if !slices.Contains(ids, c.wantRule) {
				t.Errorf("findings %v, want %s", ids, c.wantRule)
			}
			if !slices.Contains(ids, "cert-key-ecc") {
				t.Errorf("findings %v, want cert-key-ecc", ids)
			}
			if len(r.Chain) != 1 || r.Chain[0].Subject != "probe.test" {
				t.Errorf("chain %+v", r.Chain)
			}
			wantOld := c.minVer < tls.VersionTLS13
			if got := slices.Contains(r.Versions, "TLS 1.2"); got != wantOld {
				t.Errorf("versions %v", r.Versions)
			}
		})
	}
}

func TestProbeOldVersions(t *testing.T) {
	cert := selfSigned(t)
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	now := time.Now()
	r, err := Probe(addr, Options{Timeout: 3 * time.Second, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Versions, []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}) {
		t.Errorf("versions %v", r.Versions)
	}
	ids := ruleIDs(r.Findings(now))
	for _, want := range []string{"tls-old-version", "tls-no-tls13"} {
		if !slices.Contains(ids, want) {
			t.Errorf("findings %v, want %s", ids, want)
		}
	}
	if slices.Contains(ids, "tls-no-pq-kex") {
		t.Errorf("no TLS 1.3 is reported once, as tls-no-tls13: %v", ids)
	}
}

func TestProbeNotTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			c.Close()
		}
	}()
	if _, err := Probe(ln.Addr().String(), Options{Timeout: 2 * time.Second}); err == nil {
		t.Fatal("want an error for a server that does not speak TLS")
	}
}

func TestParseHelloRetry(t *testing.T) {
	//ServerHello body: version, HRR random, empty session id, suite, compression, supported_versions + key_share
	b := []byte{0x03, 0x03}
	b = append(b, helloRetryRandom...)
	b = append(b, 0, 0x13, 0x02, 0)
	ext := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x02, 0x02}
	b = append(b, byte(len(ext)>>8), byte(len(ext)))
	b = append(b, ext...)
	r, err := parseServerHello(b)
	if err != nil {
		t.Fatal(err)
	}
	if !r.retry || r.version != VersionTLS13 || r.group != 0x0202 || r.cipherSuite != 0x1302 {
		t.Errorf("got %+v", r)
	}
	if _, err := parseServerHello(b[:20]); err == nil {
		t.Error("want an error for a short ServerHello")
	}
}

func TestPublicChainWaits(t *testing.T) {
	leaf, err := x509.ParseCertificate(selfSigned(t).Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, trusted := range []bool{true, false} {
		r := &Result{Address: "h:443", Trusted: trusted, chain: []*x509.Certificate{leaf}, versions: map[uint16]bool{VersionTLS13: true},
			Groups: []GroupInfo{{0x11ec, "X25519MLKEM768", KindHybrid, false}}}
		found := false
		for _, f := range r.Findings(time.Now()) {
			if f.RuleID != "cert-key-ecc" {
				continue
			}
			found = true
			if trusted && (!f.Waits() || f.WaitingOn != certs.WaitPublicCA) {
				t.Errorf("trusted chain: finding does not wait: %+v", f)
			}
			if !trusted && f.Waits() {
				t.Errorf("private chain must stay fixable: %+v", f)
			}
		}
		if !found {
			t.Fatal("no cert-key-ecc finding")
		}
	}
}

func TestClassifySoftware(t *testing.T) {
	cases := []struct {
		host string
		h    map[string]string
		want string
	}{
		{"", map[string]string{"Server": "cloudflare", "Cf-Ray": "1-ZAG"}, "cloudflare"},
		{"", map[string]string{"Server": "nginx", "Cf-Ray": "1-ZAG"}, "cloudflare"},
		{"", map[string]string{"Server": "AmazonS3", "Via": "1.1 abc.cloudfront.net (CloudFront)"}, "cloudfront"},
		{"", map[string]string{"Server": "nginx/1.24.0 (Ubuntu)"}, "nginx"},
		{"", map[string]string{"Server": "openresty"}, "nginx"},
		{"", map[string]string{"Server": "Apache/2.4.62 (Debian)"}, "apache"},
		{"", map[string]string{"Server": "LiteSpeed"}, "litespeed"},
		{"", map[string]string{"Server": "Microsoft-IIS/10.0"}, "iis"},
		{"", map[string]string{"Server": "Caddy"}, "caddy"},
		{"", map[string]string{"X-Vercel-Id": "fra1::abc"}, "vercel"},
		{"", map[string]string{"Server": "SomethingElse/1.0"}, ""},
		{"", map[string]string{}, ""},
		//github.com itself is not GitHub Pages
		{"github.com", map[string]string{"Server": "github.com", "X-Github-Request-Id": "A:B"}, ""},
		{"", map[string]string{"Server": "GitHub.com"}, ""},
		{"octo.github.io", map[string]string{"Server": "GitHub.com", "X-Github-Request-Id": "A:B", "X-Fastly-Request-Id": "f"}, "github"},
		{"Octo.GitHub.io.", map[string]string{"Server": "GitHub.com"}, "github"},
		{"docs.example.com", map[string]string{"Server": "GitHub.com", "X-Github-Request-Id": "A:B", "X-Served-By": "cache-fra-1", "Via": "1.1 varnish"}, "github"},
		{"cdn.example.com", map[string]string{"Server": "Varnish", "X-Served-By": "cache-fra-1"}, "fastly"},
		{"notgithub.io", map[string]string{"Server": "nginx"}, "nginx"},
		//Google's own sites and APIs are not Google Cloud hosting
		{"www.google.com", map[string]string{"Server": "gws"}, ""},
		{"www.googleapis.com", map[string]string{"Server": "ESF"}, ""},
		{"app.example.com", map[string]string{"Server": "Google Frontend"}, "google"},
		{"lb.example.com", map[string]string{"Server": "nginx", "Via": "1.1 google"}, "google"},
		{"", map[string]string{"Server": "awselb/2.0"}, "awselb"},
		{"", map[string]string{"Server": "QRATOR"}, "qrator"},
		{"", map[string]string{"Server": "BigIP"}, "f5"},
		{"", map[string]string{"Server": "elb"}, ""},
	}
	for _, c := range cases {
		h := http.Header{}
		for k, v := range c.h {
			h.Set(k, v)
		}
		got := ClassifySoftware(c.host, h)
		if got.Platform != c.want || (c.want != "" && got.PlatformName == "") || got.Server != strings.TrimSpace(c.h["Server"]) {
			t.Errorf("%s %v: got %+v, want %s", c.host, c.h, got, c.want)
		}
	}
}

func TestProbeRSAKex(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "probe.test"}, DNSNames: []string{"probe.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	for _, withRSA := range []bool{true, false} {
		suites := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
		if withRSA {
			suites = append(suites, tls.TLS_RSA_WITH_AES_128_GCM_SHA256)
		}
		addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CipherSuites: suites})
		now := time.Now()
		r, err := Probe(addr, Options{Timeout: 3 * time.Second, ServerName: "probe.test", Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if r.RSAKex != withRSA || slices.Contains(ruleIDs(r.Findings(now)), "tls-rsa-kex") != withRSA {
			t.Errorf("RSA suites on %v: RSAKex %v, findings %v", withRSA, r.RSAKex, ruleIDs(r.Findings(now)))
		}
		if r.WeakCipher != "" {
			t.Errorf("modern suites reported as weak: %s", r.WeakCipher)
		}
	}
	//a server with only 3DES: reported, and its certificate is still read
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}})
	now := time.Now()
	r, err := Probe(addr, Options{Timeout: 3 * time.Second, ServerName: "probe.test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if r.WeakCipher != "3DES" || !slices.Contains(ruleIDs(r.Findings(now)), "tls-weak-cipher") || len(r.Chain) != 1 {
		t.Errorf("3DES only: weak %q, chain %d, findings %v, notes %v", r.WeakCipher, len(r.Chain), ruleIDs(r.Findings(now)), r.Notes)
	}
}

func TestReadReplyHugeServerHello(t *testing.T) {
	//record header, then a handshake header claiming a 16 MiB ServerHello
	rec := []byte{recordHandshake, 3, 3, 0, 4, msgServerHello, 0xff, 0xff, 0xff}
	if _, err := readReply(bytes.NewReader(rec)); err == nil {
		t.Fatal("want an error for a ServerHello claiming 16 MiB")
	}
}

func TestPQNotPreferred(t *testing.T) {
	hybrid := GroupInfo{0x11ec, "X25519MLKEM768", KindHybrid, false}
	classic := GroupInfo{0x001d, "x25519", KindClassic, false}
	rules := func(def uint16, groups ...GroupInfo) map[string]bool {
		r := &Result{Address: "h:443", versions: map[uint16]bool{VersionTLS13: true}, Groups: groups, defaultID: def}
		got := map[string]bool{}
		for _, f := range r.Findings(time.Now()) {
			got[f.RuleID] = true
		}
		return got
	}
	if got := rules(0x001d, hybrid, classic); !got["tls-pq-not-preferred"] || !got["tls-pq-kex-below-cnsa2"] {
		t.Errorf("hybrid accepted, classic picked: %v", got)
	}
	if got := rules(0x11ec, hybrid, classic); got["tls-pq-not-preferred"] {
		t.Errorf("hybrid picked: %v", got)
	}
	if got := rules(0x001d, classic); got["tls-pq-not-preferred"] || !got["tls-no-pq-kex"] {
		t.Errorf("classic only: %v", got)
	}
	if got := rules(0, hybrid, classic); got["tls-pq-not-preferred"] {
		t.Errorf("default unknown: %v", got)
	}
}

func TestUncheckedGroups(t *testing.T) {
	idx := func(name string) int {
		return slices.IndexFunc(Groups, func(g GroupInfo) bool { return g.Name == name })
	}
	timeout := errors.New("i/o timeout")
	errs := func(set map[string]error) []error {
		out := make([]error, len(Groups))
		for n, e := range set {
			out[idx(n)] = e
		}
		return out
	}
	x := Groups[idx("X25519MLKEM768")]
	//a timeout on the hybrid group with no browser-like handshake: not checked
	if got := uncheckedGroups(errs(map[string]error{"X25519MLKEM768": timeout, "MLKEM1024": timeout}), nil, 0); !slices.Equal(got, []string{"MLKEM1024", "X25519MLKEM768"}) {
		t.Errorf("timeouts: %v", got)
	}
	//the browser-like handshake settles X25519MLKEM768
	if got := uncheckedGroups(errs(map[string]error{"X25519MLKEM768": timeout}), nil, 0x001d); len(got) != 0 {
		t.Errorf("settled by default group: %v", got)
	}
	//a reset is a refusal only when the server also closes on a classic group it lacks
	if got := uncheckedGroups(errs(map[string]error{"X25519MLKEM768": errNoAnswer}), nil, 0); !slices.Equal(got, []string{"X25519MLKEM768"}) {
		t.Errorf("close on the hybrid only: %v", got)
	}
	if got := uncheckedGroups(errs(map[string]error{"X25519MLKEM768": errNoAnswer, "ffdhe2048": errNoAnswer}), nil, 0); len(got) != 0 {
		t.Errorf("server closes to refuse: %v", got)
	}
	if got := uncheckedGroups(errs(map[string]error{"X25519MLKEM768": timeout}), []GroupInfo{x}, 0); len(got) != 0 {
		t.Errorf("found groups are not unchecked: %v", got)
	}
	if got := uncheckedGroups(errs(map[string]error{"X25519Kyber768Draft00": timeout, "x448": timeout}), nil, 0); len(got) != 0 {
		t.Errorf("draft and classic groups are left out: %v", got)
	}

	classic := Groups[idx("x25519")]
	rules := func(r *Result) map[string]string {
		got := map[string]string{}
		for _, f := range r.Findings(time.Now()) {
			got[f.RuleID] = f.Description
		}
		return got
	}
	tls13 := map[uint16]bool{VersionTLS13: true}
	got := rules(&Result{Address: "h:443", versions: tls13, Groups: []GroupInfo{classic}, Unchecked: []string{"X25519MLKEM768"}})
	if _, bad := got["tls-no-pq-kex"]; bad || got["tls-pq-kex-unchecked"] == "" {
		t.Errorf("hybrid not checked must not read as classic only: %v", got)
	}
	got = rules(&Result{Address: "h:443", versions: tls13, Groups: []GroupInfo{classic}, Unchecked: []string{"MLKEM1024"}})
	if !strings.Contains(got["tls-no-pq-kex"], "MLKEM1024") {
		t.Errorf("refused hybrid stays critical and names the unchecked group: %v", got)
	}
	got = rules(&Result{Address: "h:443", versions: tls13, Groups: []GroupInfo{x, classic}, Unchecked: []string{"SecP384r1MLKEM1024"}})
	if !strings.Contains(got["tls-pq-kex-below-cnsa2"], "could not be checked") {
		t.Errorf("below CNSA 2.0 should say ML-KEM-1024 was not checked: %v", got)
	}
}

func TestServerEndOfSupport(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		server string
		level  model.Level
	}{
		{"Apache/2.4.29 (Unix) OpenSSL/1.1.1w", model.LevelHigh},
		{"Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips", model.LevelMedium},
		{"Apache/2.4.65 (Unix) OpenSSL/3.5.4", ""},
		{"nginx/1.30.0", ""},
	}
	for _, c := range cases {
		r := &Result{Address: "example.com:443", versions: map[uint16]bool{VersionTLS13: true}, Software: &Software{Server: c.server}}
		var got model.Level
		for _, f := range r.Findings(now) {
			if f.RuleID == "tls-server-end-of-support" {
				got = f.Level
			}
		}
		if got != c.level {
			t.Errorf("%s: level %q, want %q", c.server, got, c.level)
		}
	}
}

// dropBigHello is a middlebox in front of addr that closes connections whose first TLS record is larger than limit
func dropBigHello(t *testing.T, addr string, limit int) string {
	t.Helper()
	return dropHello(t, addr, func(rec []byte) bool { return len(rec) > 5+limit })
}

// dropHello puts a box in front of addr that closes connections whose first TLS record matches drop.
func dropHello(t *testing.T, addr string, drop func(rec []byte) bool) string {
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
			go func() {
				defer c.Close()
				head := make([]byte, 5)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				head = append(head, make([]byte, int(head[3])<<8|int(head[4]))...)
				if _, err := io.ReadFull(c, head[5:]); err != nil || drop(head) {
					return
				}
				b, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer b.Close()
				_, _ = b.Write(head)
				go func() { _, _ = io.Copy(b, c) }()
				_, _ = io.Copy(c, b)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestPQHelloBreaks(t *testing.T) {
	cert := selfSigned(t)
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	has := func(r *Result) bool { return slices.Contains(ruleIDs(r.Findings(time.Now())), "tls-pq-hello-breaks") }

	r, err := Probe(addr, Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.PQHelloBreaks || has(r) {
		t.Errorf("direct: flagged a server that takes the browser-like handshake")
	}

	r, err = Probe(dropBigHello(t, addr, 1000), Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.PQHelloBreaks || !has(r) {
		t.Errorf("behind a box dropping big hellos: not flagged, notes %v", r.Notes)
	}
	if len(r.Chain) == 0 {
		t.Errorf("certificate not read through the classic retry")
	}
	if slices.Contains(ruleIDs(r.Findings(time.Now())), "tls-pq-not-preferred") {
		t.Errorf("classic retry was taken as the browser's group")
	}
	if r.PQHelloCause != "size" {
		t.Errorf("box dropping big hellos: cause %q, want size", r.PQHelloCause)
	}

	//a box that refuses the group, whatever the size
	r, err = Probe(dropHello(t, addr, func(rec []byte) bool { return slices.Contains(offeredGroups(rec), 0x11ec) }), Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.PQHelloBreaks || r.PQHelloCause != "group" || !has(r) {
		t.Errorf("box refusing X25519MLKEM768: breaks %v cause %q, notes %v", r.PQHelloBreaks, r.PQHelloCause, r.Notes)
	}
}

func TestPaddedHello(t *testing.T) {
	h := hello{host: "example.com", tls13: true, groups: classicGroups, suites: tls13Suites}
	if n := len(h.marshal()); n > 400 {
		t.Fatalf("unpadded hello %d bytes", n)
	}
	h.padTo = browserHelloSize
	rec := h.marshal()
	if len(rec) != browserHelloSize || int(rec[3])<<8|int(rec[4]) != browserHelloSize-5 {
		t.Fatalf("padded hello %d bytes, record length %d", len(rec), int(rec[3])<<8|int(rec[4]))
	}
	if !slices.Equal(offeredGroups(rec), classicGroups) {
		t.Fatalf("groups %v", offeredGroups(rec))
	}
}

// offeredGroups reads supported_groups from a ClientHello record.
func offeredGroups(rec []byte) []uint16 {
	if len(rec) < 5+4+2+32+1 {
		return nil
	}
	b := rec[5+4+2+32:]
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		b = b[n:]
		return true
	}
	if !skip(1+int(b[0])) || len(b) < 2 || !skip(2+(int(b[0])<<8|int(b[1]))) || len(b) < 1 || !skip(1+int(b[0])) || !skip(2) {
		return nil
	}
	for len(b) >= 4 {
		typ, n := int(b[0])<<8|int(b[1]), int(b[2])<<8|int(b[3])
		if len(b) < 4+n {
			return nil
		}
		if typ == extSupportedGroups && n >= 2 {
			var out []uint16
			for d := b[6 : 4+n]; len(d) >= 2; d = d[2:] {
				out = append(out, uint16(d[0])<<8|uint16(d[1]))
			}
			return out
		}
		b = b[4+n:]
	}
	return nil
}

func TestCheckBackendsMixed(t *testing.T) {
	cert := selfSigned(t)
	a := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	_, port, _ := net.SplitHostPort(a)
	//a second "backend" on another loopback address, same port, classic groups only
	serveOn(t, "127.0.0.2:"+port, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}}) // qshift:ignore go-tls-curves-no-pq test server that stands for an old backend
	r, err := Probe(a, Options{Timeout: 3 * time.Second, ServerName: "probe.test"})
	if err != nil {
		t.Fatal(err)
	}
	CheckBackends(r, "probe.test", port, []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")}, Options{Timeout: 2 * time.Second})
	if !r.BackendsMixed || len(r.Backends) != 3 {
		t.Fatalf("backends %+v mixed %v", r.Backends, r.BackendsMixed)
	}
	if r.Backends[0].Default != "X25519MLKEM768" || r.Backends[1].Default != "X25519" || r.Backends[2].Error == "" {
		t.Fatalf("backends %+v", r.Backends)
	}
	if !slices.Contains(ruleIDs(r.Findings(time.Now())), "tls-backends-mixed") {
		t.Fatalf("findings %v", ruleIDs(r.Findings(time.Now())))
	}

	//all the same: no finding, one address: nothing checked
	same := &Result{}
	CheckBackends(same, "probe.test", port, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Options{})
	if same.Backends != nil {
		t.Fatal("one address must not be checked again")
	}
	two := &Result{}
	CheckBackends(two, "probe.test", port, []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")}, Options{Timeout: 2 * time.Second})
	if two.BackendsMixed || len(two.Notes) != 0 {
		t.Fatalf("same backends: %+v", two)
	}
}

func TestProbeAES256(t *testing.T) {
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	now := time.Now()
	r, err := Probe(addr, Options{Timeout: 3 * time.Second, ServerName: "probe.test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if r.AES256 == nil || !*r.AES256 || slices.Contains(ruleIDs(r.Findings(now)), "tls-cipher-below-cnsa2") {
		t.Errorf("Go server accepts every TLS 1.3 suite: AES256 %v, findings %v", r.AES256, ruleIDs(r.Findings(now)))
	}
	if r.ChainVersion != "TLS 1.3" || !strings.HasPrefix(r.ChainCipher, "TLS_") {
		t.Errorf("handshake that read the certificate: %q %q", r.ChainVersion, r.ChainCipher)
	}
	//a server that takes only a post-quantum group still answers the AES-256 test
	addrPQ := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	rPQ, err := Probe(addrPQ, Options{Timeout: 3 * time.Second, ServerName: "probe.test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if rPQ.AES256 == nil || !*rPQ.AES256 {
		t.Errorf("post-quantum only server: AES256 %v, notes %v", rPQ.AES256, rPQ.Notes)
	}
	//no TLS 1.3 at all: the AES-256 test says nothing
	addr12 := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MaxVersion: tls.VersionTLS12})
	r12, err := Probe(addr12, Options{Timeout: 3 * time.Second, ServerName: "probe.test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if r12.AES256 != nil {
		t.Errorf("TLS 1.2 only server: AES256 %v", *r12.AES256)
	}
	if r12.ChainVersion != "TLS 1.2" || !strings.Contains(r12.ChainCipher, "_WITH_") {
		t.Errorf("TLS 1.2 only server: handshake %q %q", r12.ChainVersion, r12.ChainCipher)
	}
	//Go servers cannot turn TLS 1.3 suites off, so the other side is checked on the result
	no := false
	r2 := &Result{versions: map[uint16]bool{VersionTLS13: true}, AES256: &no}
	if !slices.Contains(ruleIDs(r2.Findings(now)), "tls-cipher-below-cnsa2") {
		t.Errorf("no AES-256: findings %v", ruleIDs(r2.Findings(now)))
	}
	r2.AES256 = nil
	if slices.Contains(ruleIDs(r2.Findings(now)), "tls-cipher-below-cnsa2") {
		t.Errorf("unsettled AES-256 test reported: %v", ruleIDs(r2.Findings(now)))
	}
}
