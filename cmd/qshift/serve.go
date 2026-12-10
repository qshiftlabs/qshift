package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/qshiftlabs/qshift/internal/grade"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/probe/sshprobe"
	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
	"github.com/qshiftlabs/qshift/internal/report/jsonout"
)

// blocked are address ranges a public checker must never reach (private, shared, reserved, documentation, NAT64, relays)
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// publicIP is true for an address on the public internet
func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var errNotPublic = errors.New("address is not on the public internet")

var errOptedOut = errors.New("the owner of this address asked not to be checked")

// maxDeny caps the addresses and ranges one request may send
const maxDeny = 2000

// parseDeny reads the X-Qshift-Deny header: addresses and ranges, comma separated
func parseDeny(h string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range strings.Split(h, ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if len(out) == maxDeny {
			return nil, fmt.Errorf("more than %d entries in X-Qshift-Deny", maxDeny)
		}
		if a, err := netip.ParseAddr(v); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, fmt.Errorf("bad entry %q in X-Qshift-Deny", v)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// denyWith makes the dialer refuse the listed addresses, after DNS, and notes that it did
func denyWith(d *net.Dialer, deny []netip.Prefix, hit *atomic.Bool) *net.Dialer {
	if len(deny) == 0 {
		return d
	}
	inner := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(address); err == nil {
			a := ap.Addr().Unmap()
			for _, p := range deny {
				if p.Contains(a) {
					hit.Store(true)
					return errOptedOut
				}
			}
		}
		if inner != nil {
			return inner(network, address, c)
		}
		return nil
	}
	return d
}

// guardDialer refuses every connection to a non-public address; the check runs on the address
// actually dialed, after DNS, so a name that resolves to a private address is refused too
func guardDialer() *net.Dialer {
	return &net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !publicIP(ap.Addr()) {
			return errNotPublic
		}
		return nil
	}}
}

// takeSlot waits up to queueWait for a free check slot; false when none came free or the caller left
// ticketRe is the form of the X-Qshift-Ticket header the website sends, so a waiting page can ask where its own check is
var ticketRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// queue is the line of checks waiting for a slot, in arrival order; blocked channel senders are served first come first served
type queue struct {
	mu   sync.Mutex
	next uint64
	in   map[uint64]string //arrival number to ticket ("" without one)
}

func (q *queue) join(ticket string) uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.in == nil {
		q.in = map[uint64]string{}
	}
	q.next++
	q.in[q.next] = ticket
	return q.next
}

func (q *queue) leave(n uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.in, n)
}

// where tells whether the check with this ticket is waiting, how many wait before it, and how many wait in all
func (q *queue) where(ticket string) (waiting bool, ahead, all int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var mine uint64
	for n, t := range q.in {
		if ticket != "" && t == ticket {
			mine = n
		}
	}
	for n := range q.in {
		if mine != 0 && n < mine {
			ahead++
		}
	}
	return mine != 0, ahead, len(q.in)
}

func (s *probeServer) takeSlot(ctx context.Context, ticket string) bool {
	select {
	case s.slots <- struct{}{}:
		return true
	default:
	}
	if s.queueWait <= 0 {
		return false
	}
	defer s.line.leave(s.line.join(ticket))
	wait := time.NewTimer(s.queueWait)
	defer wait.Stop()
	select {
	case s.slots <- struct{}{}:
		return true
	case <-wait.C:
		return false
	case <-ctx.Done():
		return false
	}
}

type probeServer struct {
	token        string
	ports        []string
	allowPrivate bool
	timeout      time.Duration
	slots        chan struct{}
	queueWait    time.Duration //how long a check waits in line for a free slot
	line         queue         //checks waiting for a slot
	logTo        io.Writer
	resolver     *net.Resolver //nil is the system resolver; tests set their own
	operator     string        //who runs this checker, shown on the info page
	contact      string        //where owners ask to be left out
	hostsPort    string        //port of /v1/hosts handshakes, "" is 443; tests set their own
}

// parsePorts reads "443, 8443,22" into clean port numbers
func parsePorts(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("bad port %q in --ports", p)
		}
		out = append(out, strconv.Itoa(n))
	}
	if len(out) == 0 {
		return nil, errors.New("--ports needs at least one port")
	}
	return out, nil
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "address to listen on")
	ports := fs.String("ports", "443,8443,22,25,587,465,143,993,110,995,5432,389,636,21,990", "ports a check may use")
	max := fs.Int("max", 16, "checks at the same time; more wait in line")
	queue := fs.Duration("queue", 30*time.Second, "how long a check waits in line for a free slot before HTTP 503")
	timeout := fs.Duration("timeout", 6*time.Second, "time limit per connection")
	allowPrivate := fs.Bool("allow-private", false, "also check private and loopback addresses (test servers only)")
	operator := fs.String("operator", "", "who runs this checker, for the info page at / (a name or URL)")
	contact := fs.String("contact", "", "mail address for server owners who want to be left out, shown at /")
	if _, err := parseInterspersed(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	token := os.Getenv("QSHIFT_PROBE_TOKEN")
	if len(token) < 32 {
		fmt.Fprintln(stderr, "set QSHIFT_PROBE_TOKEN to a secret of at least 32 characters; callers send it as Authorization: Bearer TOKEN")
		return exitError
	}
	if *max < 1 {
		fmt.Fprintln(stderr, "--max must be 1 or more")
		return exitError
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "--timeout must be more than 0")
		return exitError
	}
	portList, err := parsePorts(*ports)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	s := &probeServer{token: token, ports: portList, allowPrivate: *allowPrivate, timeout: *timeout, slots: make(chan struct{}, *max), queueWait: *queue, logTo: stderr, operator: *operator, contact: *contact}
	srv := &http.Server{Addr: *listen, Handler: s.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	fmt.Fprintf(stdout, "qshift %s checking servers on http://%s (ports %s)\n", version, *listen, strings.Join(portList, ","))
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	return exitOK
}

func (s *probeServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.info)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /v1/probe", s.probe)
	mux.HandleFunc("GET /v1/load", s.load)
	mux.HandleFunc("GET /v1/hosts", s.hosts)
	return mux
}

// load tells the website how busy the checker is; with ?ticket= also whether that check waits in line and how many are before it
func (s *probeServer) load(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	inLine, ahead, all := s.line.where(validTicket(r.URL.Query().Get("ticket")))
	writeJSON(w, map[string]any{"max": cap(s.slots), "running": len(s.slots), "waiting": all, "inLine": inLine, "ahead": ahead})
}

// maxPageHosts is how many hosts one /v1/hosts call checks
const maxPageHosts = 20

// hostsParallel is how many of those handshakes run at the same time
const hostsParallel = 6

// hostKex is one host of a /v1/hosts answer; Error is set instead of the handshake when it failed
type hostKex struct {
	Host string `json:"host"`
	tlsprobe.Kex
	Error string `json:"error,omitempty"`
}

// hosts does one browser-like handshake on port 443 with each host a web page loads:
// GET /v1/hosts?hosts=a.example,b.example (names only, at most maxPageHosts), one check slot for all of them
func (s *probeServer) hosts(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	port := s.hostsPort
	if port == "" {
		port = "443"
	}
	if !slices.Contains(s.ports, port) {
		writeJSONError(w, http.StatusBadRequest, "port "+port+" is not checked here")
		return
	}
	var names []string
	for _, h := range strings.Split(r.URL.Query().Get("hosts"), ",") {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || slices.Contains(names, h) {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil || !validHostname(h) {
			writeJSONError(w, http.StatusBadRequest, "not a host name: "+h)
			return
		}
		names = append(names, h)
	}
	if len(names) == 0 || len(names) > maxPageHosts {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("give 1 to %d host names in hosts", maxPageHosts))
		return
	}
	deny, ok := readDeny(w, r)
	if !ok {
		return
	}
	if !s.slotOrBusy(w, r, "") {
		return
	}
	defer func() { <-s.slots }()
	out := make([]hostKex, len(names))
	sem := make(chan struct{}, hostsParallel)
	var wg sync.WaitGroup
	for i, h := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var denied atomic.Bool
			d := s.dialer(r.Context(), deny, &denied)
			k, err := tlsprobe.QuickKex(net.JoinHostPort(h, port), tlsprobe.Options{Timeout: s.timeout, Dialer: d})
			out[i] = hostKex{Host: h, Kex: k}
			switch {
			case denied.Load():
				out[i] = hostKex{Host: h, Error: "not checked: its owner opted out"}
			case err != nil:
				if s.logTo != nil {
					fmt.Fprintf(s.logTo, "hosts %s: %v\n", h, err)
				}
				out[i] = hostKex{Host: h, Error: "no TLS answer on port " + port}
			}
		}()
	}
	wg.Wait()
	if r.Context().Err() != nil {
		return
	}
	writeJSON(w, map[string]any{"hosts": out})
}

// authorized checks the bearer token and answers 401 when it is wrong
func (s *probeServer) authorized(w http.ResponseWriter, r *http.Request) bool {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "missing or wrong token")
		return false
	}
	return true
}

// readDeny reads the opted-out networks the website sends, answering 400 when the header is bad
func readDeny(w http.ResponseWriter, r *http.Request) ([]netip.Prefix, bool) {
	deny, err := parseDeny(r.Header.Get("X-Qshift-Deny"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	return deny, true
}

// slotOrBusy takes a check slot, or answers 503 when none frees up in time
func (s *probeServer) slotOrBusy(w http.ResponseWriter, r *http.Request, ticket string) bool {
	if !s.takeSlot(r.Context(), ticket) {
		w.Header().Set("Retry-After", "10")
		writeJSONError(w, http.StatusServiceUnavailable, "busy, try again in a few seconds")
		return false
	}
	return true
}

// validTicket is the queue ticket, or "" when it is not one
func validTicket(t string) string {
	if !ticketRe.MatchString(t) {
		return ""
	}
	return t
}

// dialer is the dialer of one check: public addresses only (unless allowPrivate), stopped with the request,
// and refusing the opted-out networks (hit is set when it did)
func (s *probeServer) dialer(ctx context.Context, deny []netip.Prefix, hit *atomic.Bool) *net.Dialer {
	d := guardDialer()
	if s.allowPrivate {
		d = &net.Dialer{}
	}
	d.Timeout = s.timeout
	d.Resolver = s.resolver
	return denyWith(stopWith(ctx, d), deny, hit)
}

// writeJSON answers with v as JSON, not cached
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// probe checks one target: GET /v1/probe?target=host[:port]|tls://host:port|ssh://host[:port]|smtp://host[:port]...&profile=cnsa2|nist|eu
func (s *probeServer) probe(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	q := r.URL.Query()
	t, err := parseTarget(strings.TrimSpace(q.Get("target")))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	host, port, _ := net.SplitHostPort(t.addr)
	//example.com. and example.com are the same name; keep one form for SNI and the report
	if h := strings.TrimSuffix(host, "."); h != host && h != "" {
		host = h
		t.addr = net.JoinHostPort(host, port)
	}
	if !slices.Contains(s.ports, port) {
		writeJSONError(w, http.StatusBadRequest, "port "+port+" is not checked here; use one of "+strings.Join(s.ports, ", "))
		return
	}
	if a, err := netip.ParseAddr(host); err == nil && !s.allowPrivate && !publicIP(a) {
		writeJSONError(w, http.StatusBadRequest, errNotPublic.Error())
		return
	} else if err != nil && !validHostname(host) {
		writeJSONError(w, http.StatusBadRequest, "not a host name: "+host)
		return
	}
	deny, ok := readDeny(w, r)
	if !ok {
		return
	}
	if a, err := netip.ParseAddr(host); err == nil {
		for _, p := range deny {
			if p.Contains(a.Unmap()) {
				writeJSONError(w, http.StatusForbidden, errOptedOut.Error())
				return
			}
		}
	}
	profile, err := grade.ParseProfile(q.Get("profile"))
	if q.Get("profile") == "" {
		profile, err = grade.ProfileCNSA2, nil
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.slotOrBusy(w, r, validTicket(r.Header.Get("X-Qshift-Ticket"))) {
		return
	}
	defer func() { <-s.slots }()

	var denied atomic.Bool
	d := s.dialer(r.Context(), deny, &denied)
	now := time.Now()
	res := &model.ScanResult{Tool: "qshift", Version: version, Root: t.scheme + "://" + t.addr, StartedAt: now.UTC(), Findings: []model.Finding{}}
	if t.scheme == "ssh" {
		pr, err := sshprobe.ProbeWith(t.addr, d)
		if denied.Load() {
			writeJSONError(w, http.StatusForbidden, errOptedOut.Error())
			return
		}
		if err != nil {
			s.Failed(w, t, err)
			return
		}
		res.Findings, res.Endpoints = pr.Findings(), []any{pr}
	} else {
		o := tlsprobe.Options{Timeout: s.timeout, Now: now, Dialer: d, StartTLS: t.startTLS()}
		pr, err := tlsprobe.Probe(t.addr, o)
		if denied.Load() {
			writeJSONError(w, http.StatusForbidden, errOptedOut.Error())
			return
		}
		if err != nil {
			s.Failed(w, t, err)
			return
		}
		if _, err := netip.ParseAddr(host); err != nil {
			tlsprobe.CheckBackends(pr, host, port, s.backendAddrs(r.Context(), host, deny), o)
		}
		res.Findings, res.Endpoints = pr.Findings(now), []any{pr}
	}
	if r.Context().Err() != nil {
		//the caller went away, nobody to answer
		return
	}
	res.FinishedAt = time.Now().UTC()
	applyGrade(res, profile)
	var b bytes.Buffer
	if err := jsonout.Write(&b, res); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
	w.Write(b.Bytes())
}

// backendAddrs are the addresses host resolves to that this checker may reach, IPv4 first
func (s *probeServer) backendAddrs(ctx context.Context, host string, deny []netip.Prefix) []netip.Addr {
	res := s.resolver
	if res == nil {
		res = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	all, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(uniqueAddrs(all), func(a netip.Addr) bool {
		return (!s.allowPrivate && !publicIP(a)) || slices.ContainsFunc(deny, func(p netip.Prefix) bool { return p.Contains(a) })
	})
}

// errProbeFailed is all a caller learns about a failed check: telling "does not resolve" apart from
// "resolves to a private address" would let callers map internal DNS through the checker
const errProbeFailed = "could not check this server: no answer, a closed port, or a name that does not resolve to a public address"

// Failed logs the real reason and answers with the generic one
func (s *probeServer) Failed(w http.ResponseWriter, t target, err error) {
	if s.logTo != nil {
		fmt.Fprintf(s.logTo, "probe %s://%s: %v\n", t.scheme, t.addr, err)
	}
	writeJSONError(w, http.StatusUnprocessableEntity, errProbeFailed)
}

// stopWith makes the dialer refuse new connections once ctx is done, so a check stops soon after the caller leaves
func stopWith(ctx context.Context, d *net.Dialer) *net.Dialer {
	inner := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if inner != nil {
			return inner(network, address, c)
		}
		return nil
	}
	return d
}

// validHostname accepts DNS names only (letters, digits, hyphens, dots), with at least one dot
func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// info tells whoever looks up this server's address what it is and how to be left out
func (s *probeServer) info(w http.ResponseWriter, r *http.Request) {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Post-quantum TLS and SSH checker</title>
<style>body{font:16px/1.6 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1d2733}code{font-size:.95em}</style></head><body>
<h1>Post-quantum TLS and SSH checker</h1>
<p>This server runs <code>qshift serve</code>, which checks how ready public TLS and SSH servers are for post-quantum cryptography`)
	if s.operator != "" {
		op := esc(s.operator)
		if strings.HasPrefix(s.operator, "https://") {
			op = `<a href="` + op + `">` + op + `</a>`
		}
		b.WriteString(", for " + op)
	}
	b.WriteString(`. Someone asked it to check a server, usually its owner.</p>
<h2>What a check does</h2>
<ul>
`)
	fmt.Fprintf(&b, "<li>It connects only to ports %s, and only to public addresses.</li>\n", esc(strings.Join(s.ports, ", ")))
	b.WriteString(`<li>It opens about 20 short connections, each the same greeting a browser or SSH client sends, offering different settings each time.</li>
<li>It reads only what the server shows to anyone: TLS and SSH versions, key exchange, ciphers and the certificate. It does not log in, guess passwords or look for weaknesses.</li>
</ul>
`)
	if s.contact != "" {
		c := esc(s.contact)
		fmt.Fprintf(&b, `<h2>Leave my servers out</h2>
<p>Write to <a href="mailto:%s">%s</a> with the host names or IP addresses. They are put on a list that this checker refuses.</p>
`, c, c)
	}
	b.WriteString("</body></html>\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, b.String())
}
