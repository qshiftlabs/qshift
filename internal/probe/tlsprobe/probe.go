package tlsprobe

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/support"
)

const (
	// maxParallel is how many test connections run at once
	maxParallel    = 4
	defaultTimeout = 8 * time.Second
	retryPause     = 300 * time.Millisecond
	settlePause    = 30 * time.Millisecond
)

// Group kinds.
const (
	KindClassic = "classic"
	KindHybrid  = "hybrid"
	KindPQ      = "pq"
)

// GroupInfo describes one TLS key exchange group (IANA "TLS Supported Groups").
type GroupInfo struct {
	ID   uint16 `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// CNSA2 is true for ML-KEM-1024 based groups
	CNSA2 bool `json:"cnsa2"`
}

// Groups tested, post-quantum first.
var Groups = []GroupInfo{
	{0x0202, "MLKEM1024", KindPQ, true},
	{0x11ed, "SecP384r1MLKEM1024", KindHybrid, true},
	{0x0201, "MLKEM768", KindPQ, false},
	{0x0200, "MLKEM512", KindPQ, false},
	{0x11ec, "X25519MLKEM768", KindHybrid, false},
	{0x11eb, "SecP256r1MLKEM768", KindHybrid, false},
	{0x6399, "X25519Kyber768Draft00", KindHybrid, false},
	{0x001d, "x25519", KindClassic, false},
	{0x001e, "x448", KindClassic, false},
	{0x0017, "secp256r1", KindClassic, false},
	{0x0018, "secp384r1", KindClassic, false},
	{0x0019, "secp521r1", KindClassic, false},
	{0x0100, "ffdhe2048", KindClassic, false},
	{0x0101, "ffdhe3072", KindClassic, false},
}

// VersionName names a protocol version.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL30:
		return "SSLv3"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// Result is everything learned about one TLS endpoint.
type Result struct {
	Address  string      `json:"address"`
	Versions []string    `json:"versions"`
	Groups   []GroupInfo `json:"groups"`
	// Unchecked are post-quantum groups whose own test got no clear answer (timeout, reset, closed) twice, so they are neither offered nor refused
	Unchecked []string `json:"uncheckedGroups,omitempty"`
	Default   string   `json:"defaultGroup,omitempty"` // what a current Go client negotiates
	// ChainVersion and ChainCipher are the TLS version and cipher suite of the handshake that read the certificates
	ChainVersion string       `json:"chainVersion,omitempty"`
	ChainCipher  string       `json:"chainCipherSuite,omitempty"`
	Chain        []certs.Info `json:"certificates,omitempty"`
	Trusted      bool         `json:"trusted"`
	// RSAKex is true when the server accepts TLS 1.2 cipher suites with RSA key transport (TLS_RSA_*)
	RSAKex bool `json:"rsaKeyExchange"`
	// WeakCipher names the broken cipher family (RC4, 3DES, DES, export, NULL) the server picked when offered only those
	WeakCipher string `json:"weakCipher,omitempty"`
	// AES256 is whether the server accepts TLS_AES_256_GCM_SHA384 in TLS 1.3 when it is the only suite offered, nil when not settled
	AES256 *bool    `json:"tls13Aes256,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	// Software is read from an HTTPS HEAD request; nil when the port does not answer HTTP
	Software *Software `json:"software,omitempty"`
	// StartTLS is the protocol the TLS was reached through (mail, PostgreSQL, LDAP, FTP)
	StartTLS string `json:"startTLS,omitempty"`
	// PQHelloBreaks is true when a browser-like handshake offering a post-quantum group fails and a classic-only one works
	PQHelloBreaks bool `json:"pqHelloBreaks,omitempty"`
	// PQHelloCause says why: "size" when a classic ClientHello padded to the same size fails too, "group" when it gets through
	PQHelloCause string `json:"pqHelloCause,omitempty"`
	// JWKS is the login token key set the site publishes through OpenID Connect or OAuth discovery
	JWKS *JWKS `json:"jwks,omitempty"`
	// Backends is one handshake per address of the name, when it resolves to more than one
	Backends []Backend `json:"backends,omitempty"`
	// BackendsMixed is true when some addresses give post-quantum key exchange and others classic
	BackendsMixed bool `json:"backendsMixed,omitempty"`
	// HTTP3 is the QUIC handshake, made when the HTTPS answer advertises HTTP/3
	HTTP3 *HTTP3 `json:"http3,omitempty"`
	// h3Port is the UDP port the Alt-Svc header offers HTTP/3 on
	h3Port   string
	versions map[uint16]bool
	chain    []*x509.Certificate
	// defaultID is the group a current Go client negotiated
	defaultID uint16
	// verified is the chain up to the trusted root, when the chain checks out
	verified []*x509.Certificate
	// verifiedAll are all trusted paths of the server certificate
	verifiedAll [][]*x509.Certificate
	// scts are the SCTs the server sent in the handshake
	scts [][]byte
}

// Options control a probe.
type Options struct {
	Timeout time.Duration
	// ServerName overrides the name sent in SNI and checked in the certificate
	ServerName string
	Now        time.Time
	// Dialer makes every connection; its Timeout is replaced by Timeout. Its Control can refuse addresses
	Dialer *net.Dialer
	// StartTLS is the protocol (StartTLSSMTP, StartTLSPostgres, ...) spoken before TLS, "" when TLS starts at once
	StartTLS string
}

// Probe tests one host:port.
func Probe(addr string, opts Options) (*Result, error) {
	if opts.Timeout == 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if opts.ServerName == "" {
		opts.ServerName = host
	}
	d := &net.Dialer{}
	if opts.Dialer != nil {
		cp := *opts.Dialer
		d = &cp
	}
	d.Timeout = opts.Timeout
	opts.Dialer = d
	//reachability first, so a closed port or a mail server without STARTTLS gives one clear error instead of twenty
	c, err := dial(opts, addr)
	if err != nil {
		return nil, err
	}
	c.Close()

	res := &Result{Address: addr, StartTLS: opts.StartTLS, versions: map[uint16]bool{}}
	var wg sync.WaitGroup
	//a few connections at a time, and a second try, so servers that limit connections per client still answer every test
	parallel := maxParallel
	if opts.StartTLS != "" {
		//mail and database servers often allow only a few connections per client
		parallel = 2
	}
	sem := make(chan struct{}, parallel)
	//a server that answers nothing at all is not asked everything
	var answered, silent atomic.Int32
	try := func(h hello, times int) (reply, error) {
		var r reply
		var err error
		for n := 0; n < times; n++ {
			if n > 0 {
				time.Sleep(retryPause)
			}
			sem <- struct{}{}
			if answered.Load() == 0 && silent.Load() >= maxSilent {
				<-sem
				return r, errSilent
			}
			r, err = exchange(opts, addr, h)
			<-sem
			if err == nil || isRefusal(err) {
				answered.Add(1)
			} else {
				silent.Add(1)
			}
			if err == nil {
				break
			}
		}
		return r, err
	}

	//CNSA 1.0 and 2.0 both ask for AES-256: TLS_AES_256_GCM_SHA384 offered alone, with every group so a server
	//that takes only ML-KEM-1024 still answers (the empty key share brings a HelloRetryRequest that names the suite)
	allGroups := make([]uint16, len(Groups))
	for i, g := range Groups {
		allGroups[i] = g.ID
	}
	oldVersions := []uint16{VersionSSL30, VersionTLS10, VersionTLS11, VersionTLS12}
	var hellos []hello
	for _, v := range oldVersions {
		hellos = append(hellos, hello{host: opts.ServerName, version: v, groups: classicGroups, suites: legacySuites})
	}
	rsaTest, weakTest, aesTest, groupTest := len(hellos), len(hellos)+1, len(hellos)+2, len(hellos)+3
	hellos = append(hellos,
		hello{host: opts.ServerName, version: VersionTLS12, groups: classicGroups, suites: rsaKexSuites},
		hello{host: opts.ServerName, version: VersionTLS12, groups: classicGroups, suites: weakSuiteList},
		hello{host: opts.ServerName, tls13: true, groups: allGroups, suites: []uint16{suiteAES256}})
	for _, g := range Groups {
		hellos = append(hellos, hello{host: opts.ServerName, tls13: true, groups: []uint16{g.ID}, suites: tls13Suites})
	}
	replies, errs := make([]reply, len(hellos)), make([]error, len(hellos))
	for i, h := range hellos {
		wg.Go(func() { replies[i], errs[i] = try(h, 2) })
	}
	wg.Wait()
	cutOff := settleResets(hellos, replies, errs, func(h hello) (reply, error) { return try(h, 1) })

	//said is the answer to a test when it was a ServerHello
	said := func(i int) (reply, bool) { return replies[i], errs[i] == nil && !replies[i].alert }
	for i, v := range oldVersions {
		if r, ok := said(i); ok && r.version == v {
			res.versions[v] = true
		}
	}
	if r, ok := said(rsaTest); ok && r.version == VersionTLS12 {
		res.RSAKex = true
	}
	if r, ok := said(weakTest); ok && r.version >= VersionSSL30 && r.version <= VersionTLS12 {
		res.WeakCipher = weakSuites[r.cipherSuite]
	}
	groupErr := errs[groupTest:]
	for i, g := range Groups {
		if r, ok := said(groupTest + i); ok && r.version == VersionTLS13 && r.group == g.ID {
			res.Groups = append(res.Groups, g)
			res.versions[VersionTLS13] = true
		}
	}
	if r, ok := said(aesTest); ok && r.version == VersionTLS13 {
		has := r.cipherSuite == suiteAES256
		res.AES256 = &has
	} else if errs[aesTest] == nil && r.alert || errs[aesTest] != nil && isRefusal(errs[aesTest]) && !cutOff {
		no := false
		res.AES256 = &no
	}
	//with TLS 1.3 refused in every test the one for AES-256 says nothing
	if !res.versions[VersionTLS13] {
		res.AES256 = nil
	}
	tests, unanswered := len(hellos), 0
	var firstErr error
	for _, err := range errs {
		if err != nil && !isRefusal(err) {
			unanswered++
			if firstErr == nil || errors.Is(firstErr, errSilent) {
				firstErr = err
			}
		}
	}
	if len(res.versions) == 0 && unanswered < tests {
		//a server or middlebox that refuses every test hello can still take a normal client
		fetchChain(res, addr, opts)
	}
	if len(res.versions) > 0 && res.ChainVersion == "" {
		fetchChain(res, addr, opts)
	}
	for _, v := range append(oldVersions, VersionTLS13) {
		if res.versions[v] {
			res.Versions = append(res.Versions, VersionName(v))
		}
	}
	if len(res.versions) == 0 {
		if firstErr != nil {
			return nil, fmt.Errorf("no TLS answer: %w", firstErr)
		}
		return nil, errors.New("server refused every TLS version and group offered")
	}

	if unanswered > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d of %d tests got no answer (%v): the server may limit connections, so the result can be incomplete", unanswered, tests, firstErr))
	}
	if cutOff {
		res.Notes = append(res.Notes, "the server cuts off connections it took before, so what it seems to refuse was not settled: old TLS versions, RSA key exchange and AES-256 may be on although they are not listed. Check again later, or from an address without a limit")
	}

	//a group a real client got cannot be unsupported: the test for it was cut off
	if res.defaultID != 0 {
		for _, g := range Groups {
			if g.ID == res.defaultID && !slices.Contains(res.Groups, g) {
				res.Groups = append(res.Groups, g)
				res.Notes = append(res.Notes, g.Name+" was negotiated by a normal client although its own test got no answer")
			}
		}
	}
	res.Unchecked = uncheckedGroups(groupErr, res.Groups, res.defaultID)
	if len(res.Unchecked) > 0 {
		res.Notes = append(res.Notes, "could not check "+strings.Join(res.Unchecked, ", ")+": the test got no answer twice (no alert), so it is not counted as offered or refused")
	}
	if len(res.chain) > 0 && opts.StartTLS == "" {
		detectSoftware(res, addr, opts)
		detectJWKS(res, addr, opts)
		if res.h3Port != "" {
			res.HTTP3 = ProbeHTTP3(net.JoinHostPort(host, res.h3Port), opts)
			if res.HTTP3.Error != "" {
				res.Notes = append(res.Notes, "HTTP/3 is advertised (Alt-Svc h3), but the QUIC handshake did not get through: "+res.HTTP3.Error)
			}
		}
	}
	return res, nil
}

// maxSilent is how many connections may end without any answer before a server counts as silent:
// more than the tests of old versions alone, which a server with TLS 1.3 only may leave without an answer
const maxSilent = 8

var errSilent = errors.New("the server takes connections but does not answer")

// settleResets asks again, one at a time, what ended with a reset or close while the server answered other tests: a
// limit on connections looks the same as a refusal. cutOff says a test that worked before is cut off now too, so
// nothing was settled.
func settleResets(hellos []hello, replies []reply, errs []error, ask func(hello) (reply, error)) (cutOff bool) {
	//a test the server answered, best with a ServerHello
	works := func() int {
		at := -1
		for i, err := range errs {
			if err == nil && !replies[i].alert {
				return i
			}
			if err == nil && at < 0 {
				at = i
			}
		}
		return at
	}
	//the later rounds are slower, for a server that takes a moment to let go of old connections; they come only when
	//something showed a limit: an answer where a reset was before, or a reset where an answer was
	for _, pause := range []time.Duration{settlePause, retryPause, retryPause} {
		left, changed := false, false
		for i, err := range errs {
			if err == nil || !isRefusal(err) {
				continue
			}
			time.Sleep(pause)
			if r, err := ask(hellos[i]); err == nil {
				replies[i], errs[i], changed = r, nil, true
			} else {
				left = true
			}
		}
		if !left {
			return false
		}
		cutOff = false
		if at := works(); at >= 0 {
			time.Sleep(pause)
			_, err := ask(hellos[at])
			cutOff = err != nil && isRefusal(err)
		}
		if !cutOff && !changed {
			return false
		}
	}
	return cutOff
}

// uncheckedGroups names the post-quantum groups whose test ended without an alert or a ServerHello (errs by index of Groups).
// A reset or close counts as a refusal only when the server also closes on a classic group it lacks, since a rate limiter
// does the same. X25519MLKEM768 is settled when a browser-like TLS 1.3 handshake, which offers it first, got through;
// the old Kyber draft is left out
func uncheckedGroups(errs []error, found []GroupInfo, defaultID uint16) []string {
	closesToRefuse := false
	for i, g := range Groups {
		if i < len(errs) && errs[i] != nil && g.Kind == KindClassic && isRefusal(errs[i]) && !slices.Contains(found, g) {
			closesToRefuse = true
		}
	}
	var out []string
	for i, g := range Groups {
		if i >= len(errs) || errs[i] == nil || g.Kind == KindClassic || g.ID == 0x6399 || slices.Contains(found, g) {
			continue
		}
		if isRefusal(errs[i]) && closesToRefuse {
			continue
		}
		if g.ID == 0x11ec && defaultID != 0 {
			continue
		}
		out = append(out, g.Name)
	}
	return out
}

// isRefusal is a connection the server ended because it did not like the offer, which is an answer, not an error.
func isRefusal(err error) bool {
	if errors.Is(err, errNoAnswer) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "connection reset") || strings.Contains(s, "broken pipe") || strings.Contains(s, "forcibly closed")
}

// browserHelloSize is the record a browser-like client sends with an X25519MLKEM768 key share
const browserHelloSize = 1550

// helloBreakCause sends a classic ClientHello padded to the size of the browser-like one: when it gets an answer the size is fine and the post-quantum group itself is refused
func helloBreakCause(opts Options, addr string) string {
	h := hello{host: opts.ServerName, tls13: true, groups: classicGroups, suites: tls13Suites}
	if _, err := exchange(opts, addr, h); err != nil {
		return ""
	}
	h.padTo = browserHelloSize
	for try := 0; try < 2; try++ {
		if _, err := exchange(opts, addr, h); err == nil {
			return "group"
		}
		time.Sleep(retryPause)
	}
	return "size"
}

// fetchChain does a real handshake with a current Go client to read the certificates and the default group.
func fetchChain(res *Result, addr string, opts Options) {
	browser := browserConfig(opts.ServerName)
	conn, err := dialTLS(opts, addr, browser)
	if err != nil {
		//the same client without the big post-quantum key share: a server or middlebox that drops large ClientHellos answers this one
		classic := browser.Clone()
		classic.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} // qshift:ignore go-tls-curves-no-pq the probe compares with a classic-only client on purpose, to find servers that drop post-quantum handshakes
		if c2, err2 := dialTLS(opts, addr, classic); err2 == nil {
			//one more browser-like try, so a passing hiccup is not reported
			if c3, err3 := dialTLS(opts, addr, browser); err3 == nil {
				c2.Close()
				conn, err = c3, nil
			} else {
				res.PQHelloBreaks = true
				res.PQHelloCause = helloBreakCause(opts, addr)
				res.Notes = append(res.Notes, "a browser-like handshake offering X25519MLKEM768 failed twice ("+err3.Error()+") while the same client with classic groups only got through")
				conn, err = c2, nil
			}
		}
	}
	if err != nil && res.WeakCipher != "" {
		//a server with only broken cipher suites: read its certificate with them
		var suites []uint16
		for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			suites = append(suites, s.ID)
		}
		var c2 *tls.Conn
		c2, err = dialTLS(opts, addr, &tls.Config{
			ServerName:         opts.ServerName,
			InsecureSkipVerify: true,             // the chain is checked below, as for the first try
			MinVersion:         tls.VersionTLS10, // qshift:ignore go-tls-old-version the probe must offer old versions to grade servers that still accept them
			MaxVersion:         tls.VersionTLS12, // qshift:ignore go-tls12-cap only to read the certificate of a server that has nothing but broken TLS 1.2 cipher suites
			CipherSuites:       suites,
		})
		if err == nil {
			conn = c2
		}
	}
	if err != nil {
		msg := "certificate not read: " + err.Error()
		if !res.versions[VersionTLS12] && strings.Contains(err.Error(), "handshake failure") {
			//Go 1.27 leaves ML-DSA out of signature_algorithms_cert (go.dev/issue/82536)
			msg = "certificate not read: the server refused the certificate check of this client, which is what a server with only an ML-DSA certificate does (Go 1.27 clients do not accept ML-DSA certificates yet); confirm with: openssl s_client -connect " + addr + " -groups " + groupList(res.Groups)
		}
		res.Notes = append(res.Notes, msg)
		return
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if st.CurveID != 0 {
		res.Default = st.CurveID.String()
		//Groups lists TLS 1.3 groups only
		//a classic-only retry says nothing about which group a browser gets
		if st.Version == tls.VersionTLS13 && !res.PQHelloBreaks {
			res.defaultID = uint16(st.CurveID)
		}
	}
	res.versions[st.Version] = true
	res.ChainVersion, res.ChainCipher = VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
	res.chain = st.PeerCertificates
	for _, c := range st.PeerCertificates {
		res.Chain = append(res.Chain, certs.Describe(c))
	}
	if len(st.PeerCertificates) > 0 {
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		chains, verr := st.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: opts.ServerName, Intermediates: inter, CurrentTime: opts.Now})
		res.Trusted = verr == nil
		if verr == nil && len(chains) > 0 {
			res.verified, res.verifiedAll, res.scts = chains[0], chains, st.SignedCertificateTimestamps
		}
		if verr != nil {
			res.Notes = append(res.Notes, "certificate not trusted: "+verr.Error())
		}
	}
}

// browserConfig is a current client: hybrid post-quantum groups first, then classic ones
func browserConfig(serverName string) *tls.Config {
	curves := make([]tls.CurveID, 0, len(Groups))
	for _, g := range []uint16{0x11ec, 0x11eb, 0x11ed, 0x0202, 0x001d, 0x0017, 0x0018, 0x0019} {
		curves = append(curves, tls.CurveID(g))
	}
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,             // the chain is checked by the caller, and graded even when untrusted
		MinVersion:         tls.VersionTLS10, // qshift:ignore go-tls-old-version the probe must offer old versions to grade servers that still accept them
		CurvePreferences:   curves,
	}
}

func withoutDraft(names []string) []string {
	var out []string
	for _, n := range names {
		if !strings.Contains(n, "Kyber") {
			out = append(out, n)
		}
	}
	return out
}

func groupList(gs []GroupInfo) string {
	var n []string
	for _, g := range gs {
		n = append(n, g.Name)
	}
	return strings.Join(n, ":")
}

// Findings grades a probe result against CNSA 2.0.
func (r *Result) Findings(now time.Time) []model.Finding {
	loc := model.Location{Endpoint: r.Endpoint()}
	base := model.Finding{Kind: model.KindEndpoint, Location: loc, Confidence: "high"}
	var out []model.Finding
	add := func(id string, lvl model.Level, alg, prim, desc, fix string) *model.Finding {
		f := base
		f.RuleID, f.Level, f.Algorithm, f.Primitive, f.Description, f.Fix = id, lvl, alg, prim, desc, fix
		out = append(out, f)
		return &out[len(out)-1]
	}

	var old []string
	for _, v := range []uint16{VersionSSL30, VersionTLS10, VersionTLS11} {
		if r.versions[v] {
			old = append(old, VersionName(v))
		}
	}
	if len(old) > 0 {
		add("tls-old-version", model.LevelHigh, strings.Join(old, ", "), "protocol", "Server accepts "+strings.Join(old, " and ")+", which are broken or deprecated today",
			"Turn off everything below TLS 1.2 (nginx: ssl_protocols TLSv1.2 TLSv1.3; Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3).")
	}
	if !r.versions[VersionTLS13] {
		add("tls-no-tls13", model.LevelHigh, "TLS 1.2", "protocol", "Server does not speak TLS 1.3, so no post-quantum key exchange is possible",
			"Enable TLS 1.3; post-quantum key exchange exists only there.")
	}

	if r.Software != nil {
		if m := serverOpenSSL.FindStringSubmatch(r.Software.Server); m != nil {
			if st, ok := support.Check("openssl", m[1], now); ok && st.Ended {
				//distributions patch their own old OpenSSL builds, so a vendor build is below the profile, not weak
				lvl, note := model.LevelHigh, ""
				if vendorBuild.MatchString(r.Software.Server) {
					lvl, note = model.LevelMedium, " The header names a vendor build, and Linux distributions patch their own builds of old branches for longer: check the distribution's support."
				}
				add("tls-server-end-of-support", lvl, "OpenSSL "+m[1], "library", "The server's Server header says it runs "+st.Sentence(m[1])+note,
					"Update the server's OpenSSL to a supported branch, "+st.Upgrade+", and hide version numbers from the Server header (Apache: ServerTokens Prod).")
			}
		}
	}
	if r.PQHelloBreaks {
		why, fix := "", "Update the server or the device in front of it (load balancer, firewall, IPS) so it accepts large ClientHellos split over two TCP segments, or allows X25519MLKEM768."
		switch r.PQHelloCause {
		case "size":
			why = ". A classic ClientHello padded to the same size fails too, so the size is the cause: something in the path drops large ClientHellos"
			fix = "Update or reconfigure the device in front of the server (load balancer, firewall, IPS, VPN) so it accepts ClientHellos of about 1.5 KB split over two TCP segments; a path MTU problem shows the same way."
		case "group":
			why = ". A classic ClientHello padded to the same size gets through, so the size is not the cause: the server or a device that reads the handshake refuses the X25519MLKEM768 group itself"
			fix = "Update the server's TLS library (OpenSSL 3.5 or newer, or the vendor's current release) or the inspecting device in front of it so it accepts X25519MLKEM768."
		}
		add("tls-pq-hello-breaks", model.LevelHigh, "X25519MLKEM768", "key-agree", "A handshake like current browsers send (X25519MLKEM768 offered first, a ClientHello of about 1.5 KB in two TCP segments) fails, while the same client offering classic groups only gets through: Chrome, Edge and Firefox visitors may not reach this server at all"+why,
			fix+" Confirm with: openssl s_client -connect "+r.Address+" -groups X25519MLKEM768:X25519 (OpenSSL 3.5+).")
	}
	if r.WeakCipher != "" {
		add("tls-weak-cipher", model.LevelHigh, r.WeakCipher, "cipher", "Server accepts broken "+r.WeakCipher+" cipher suites, which can be attacked today",
			"Allow only AES-GCM and ChaCha20 cipher suites (nginx: ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20; Apache: SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20).")
	}
	if r.versions[VersionTLS13] && r.AES256 != nil && !*r.AES256 {
		//counted under the CNSA 2.0 profile only (grade.CNSAOnly): AES-128 is not weak, CNSA asks for AES-256
		add("tls-cipher-below-cnsa2", model.LevelMedium, "TLS 1.3 without AES-256-GCM", "cipher", "Server does not accept TLS_AES_256_GCM_SHA384 in TLS 1.3, so it uses AES-128 or ChaCha20: fine against attacks today and later, but CNSA 2.0 (and CNSA 1.0 before it) asks for AES-256",
			"Allow TLS_AES_256_GCM_SHA384 (OpenSSL: Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256; nginx: ssl_conf_command Ciphersuites ...). Only needed when CNSA applies to you.")
	}
	if r.RSAKex {
		//medium, not critical: current clients always pick ECDHE, and TLS 1.2+ protects that choice from downgrade
		add("tls-rsa-kex", model.LevelMedium, "RSA key transport", "key-agree", "Server still accepts RSA key exchange (TLS_RSA_* cipher suites): current browsers never use it, but a connection from an old client that does can be decrypted later by a quantum computer, or by anyone who gets the certificate key",
			"Turn off the TLS_RSA_* cipher suites and keep the ECDHE ones (nginx: ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20; Apache: SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20). Current browsers do not need them.")
	}

	var cnsa, pq, classic []string
	for _, g := range r.Groups {
		switch {
		case g.CNSA2:
			cnsa = append(cnsa, g.Name)
		case g.Kind == KindClassic:
			classic = append(classic, g.Name)
		default:
			pq = append(pq, g.Name)
		}
	}
	//name the standardized ML-KEM groups when there are any, not the old Kyber draft
	if std := withoutDraft(pq); len(std) > 0 {
		pq = std
	}
	var cnsaUnchecked []string
	for _, g := range Groups {
		if g.CNSA2 && slices.Contains(r.Unchecked, g.Name) {
			cnsaUnchecked = append(cnsaUnchecked, g.Name)
		}
	}
	notChecked := func(names []string) string {
		if len(names) == 0 {
			return ""
		}
		return "; the test for " + strings.Join(names, ", ") + " got no answer twice, so that could not be checked"
	}
	switch {
	case len(cnsa) == 0 && len(pq) == 0 && r.versions[VersionTLS13] && slices.Contains(r.Unchecked, "X25519MLKEM768"):
		add("tls-pq-kex-unchecked", model.LevelInfo, strings.Join(r.Unchecked, ", "), "key-agree", "Post-quantum key exchange could not be checked: the tests for "+strings.Join(r.Unchecked, ", ")+" got no answer twice (no refusal), and a browser-like handshake did not settle it. The server or something in front of it may limit connections",
			"Check again later. To check by hand: openssl s_client -connect "+r.Address+" -groups X25519MLKEM768 (OpenSSL 3.5+); a handshake that completes means it is offered.")
	case len(cnsa) == 0 && len(pq) == 0 && r.versions[VersionTLS13]:
		add("tls-no-pq-kex", model.LevelCritical, strings.Join(classic, ", "), "key-agree", "Key exchange is classic only ("+strings.Join(classic, ", ")+"): traffic recorded today can be decrypted later"+notChecked(r.Unchecked),
			"Offer X25519MLKEM768 now (OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Apache on OpenSSL 3.5), and SecP384r1MLKEM1024 or MLKEM1024 for CNSA 2.0.")
	case len(cnsa) == 0 && len(pq) > 0:
		add("tls-pq-kex-below-cnsa2", model.LevelMedium, strings.Join(pq, ", "), "key-agree", "Post-quantum key exchange is on ("+strings.Join(pq, ", ")+"), but CNSA 2.0 requires ML-KEM-1024"+notChecked(cnsaUnchecked),
			"Also offer SecP384r1MLKEM1024 or MLKEM1024 (OpenSSL 3.5+) next to X25519MLKEM768: browsers do not offer the ML-KEM-1024 groups yet and keep using X25519MLKEM768.")
	case len(cnsa) > 0:
		add("tls-pq-kex-cnsa2", model.LevelOK, strings.Join(cnsa, ", "), "key-agree", "Server offers CNSA 2.0 key exchange ("+strings.Join(cnsa, ", ")+")", "")
	}
	if r.BackendsMixed {
		var classic []string
		for _, b := range r.Backends {
			if b.Error == "" && !b.pq {
				classic = append(classic, b.Address)
			}
		}
		add("tls-backends-mixed", model.LevelCritical, "classic key exchange", "key-agree", "The name resolves to several servers and they differ: "+strings.Join(classic, ", ")+" give current browsers classic key exchange while the others give post-quantum, so some visitors' traffic is not protected",
			"Update every server behind the name (or every load balancer node) to the same TLS setup with X25519MLKEM768, then check again.")
	}
	//browsers move to HTTP/3 after the Alt-Svc header, and the QUIC listener can have its own TLS settings
	if h := r.HTTP3; h != nil && h.Error == "" && !h.PQ {
		if def := r.defaultGroup(); def != nil && def.Kind != KindClassic {
			f := add("tls-http3-classic", model.LevelCritical, h.Group, "key-agree", "Over HTTP/3 (QUIC, UDP "+h.Address+") the server picks "+h.Group+" for a client that offers X25519MLKEM768, while over TCP it picks "+def.Name+": browsers switch to HTTP/3 after the Alt-Svc header, so most of their traffic is not protected",
				"Give the HTTP/3 (QUIC) listener the same key exchange groups as the TCP one, with X25519MLKEM768 first: QUIC often runs on its own TLS library or settings. Until it can, removing h3 from the Alt-Svc header keeps browsers on TCP.")
			f.Location.Endpoint = "quic://" + h.Address
		}
	}
	//a browser offers a hybrid group and a classic one; a server that picks the classic one leaves browsers unprotected
	if def := r.defaultGroup(); def != nil && def.Kind == KindClassic && len(cnsa)+len(pq) > 0 {
		add("tls-pq-not-preferred", model.LevelCritical, def.Name, "key-agree", "Server accepts post-quantum key exchange ("+strings.Join(slices.Concat(cnsa, pq), ", ")+") but picks "+def.Name+" when a client offers both, as current browsers do: their traffic is not protected",
			"Put the post-quantum group first in the server's group list (nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; OpenSSL: Groups X25519MLKEM768:X25519:...), or remove the list so the library default applies.")
	}

	r.jwksFindings(add)

	for i, c := range r.chain {
		what := "server certificate"
		if i > 0 {
			what = "intermediate certificate " + fmt.Sprint(i)
		}
		fs := certs.Findings(c, loc, what, now)
		if r.Trusted {
			certs.WaitOnPublicCA(fs)
		}
		out = append(out, fs...)
	}
	if r.Trusted {
		out = append(out, certs.ChromeP256CA(r.verified, loc)...)
		out = append(out, certs.ChromeRootLimit(r.verifiedAll, r.scts, loc, now)...)
		if len(r.chain) > 0 {
			out = append(out, certs.Lifetime(r.chain[0], loc, now)...)
		}
	}
	return out
}

// defaultGroup is the TLS 1.3 group a current client got, nil when unknown
func (r *Result) defaultGroup() *GroupInfo {
	if r.defaultID == 0 {
		return nil
	}
	for i := range Groups {
		if Groups[i].ID == r.defaultID {
			return &Groups[i]
		}
	}
	return nil
}

// Endpoint is the address with its scheme: tls://, or smtp://, imap://, pop3:// for STARTTLS.
func (r *Result) Endpoint() string {
	if r.StartTLS != "" {
		return r.StartTLS + "://" + r.Address
	}
	return "tls://" + r.Address
}

var (
	serverOpenSSL = regexp.MustCompile(`(?i)\bOpenSSL/(\d+\.\d+\.\d+[a-z]{0,2})`)
	vendorBuild   = regexp.MustCompile(`(?i)-fips|red ?hat|centos|rocky|alma|ubuntu|debian|suse|amazon|oracle`)
)
