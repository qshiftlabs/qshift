// Package logs counts which TLS key exchange groups the clients of a server got, from its access
// log, so an owner sees how many connections are post-quantum and which clients are still classic.
package logs

import (
	"bufio"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
)

// Stats is what one or more logs showed.
type Stats struct {
	// Lines read, and the ones that named the group the connection got
	Lines   int `json:"lines"`
	WithTLS int `json:"withGroup"`
	// PQ counts connections with a post-quantum or hybrid group
	PQ int `json:"postQuantum"`
	// Groups the connections got, most used first
	Groups []Count `json:"groups"`
	// Offered counts lines that logged the groups the client offered (nginx $ssl_curves), and how
	// many of those offered a post-quantum one
	Offered   int `json:"offered,omitempty"`
	OfferedPQ int `json:"offeredPostQuantum,omitempty"`
	// OfferedPQGotClassic counts connections that offered a post-quantum group and got a classic one
	OfferedPQGotClassic int `json:"offeredPostQuantumGotClassic,omitempty"`
	// Clients are the client families (from the User-Agent), the most classic connections first
	Clients []Client `json:"clients,omitempty"`

	groups  map[string]int
	clients map[string]*Client
}

// Count is one group and how often it was used.
type Count struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

// Client is one client family and its connections.
type Client struct {
	Name    string `json:"name"`
	Total   int    `json:"total"`
	PQ      int    `json:"postQuantum"`
	Classic int    `json:"classic"`
}

type group struct{ name, kind string }

var (
	known = map[string]group{}
	//names (HAProxy writes them in capitals) and the hex ids nginx prints for groups its OpenSSL cannot name (0x11ec)
	groupRe   = regexp.MustCompile(`(?i)\b(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem(?:512|768|1024)|x25519kyber768draft00|x25519|x448|secp256r1|prime256v1|secp384r1|secp521r1|ffdhe(?:2048|3072|4096|6144|8192)|curvep(?:256|384|521)|0x[0-9a-f]{4})\b`)
	quotedRe  = regexp.MustCompile(`"([^"\\]*(?:\\.[^"\\]*)*)"`)
	uaRe      = regexp.MustCompile(`^[A-Za-z][\w.+-]*/\S`)
	majorRe   = regexp.MustCompile(`^(\d+)`)
	requestRe = regexp.MustCompile(`^[A-Z]+ \S+ HTTP/`)
	hexRunRe  = regexp.MustCompile(`\b[0-9A-Fa-f]{4,256}\b`)
	//Caddy's JSON access log (tls.curve, a number) once caddyserver/caddy#8065 is in a release
	//request targets and URLs can hold any text, also a group name (/docs/x25519)
	urlPartRe  = regexp.MustCompile(`"[A-Z]+ [^"\s]+ HTTP/[^"]*"|"(?:uri|url|request_uri|path|referer|http_referer)"\s*:\s*"(?:[^"\\]|\\.)*"|"https?://[^"]*"`)
	curveNumRe = regexp.MustCompile(`"curve"\s*:\s*(\d{1,5})\b`)
)

func init() {
	for _, g := range tlsprobe.Groups {
		k := g.Kind
		if k == tlsprobe.KindHybrid {
			k = tlsprobe.KindPQ
		}
		gi := group{g.Name, k}
		known[strings.ToLower(g.Name)] = gi
		known["0x"+strconv.FormatUint(uint64(g.ID)|0x10000, 16)[1:]] = gi
	}
	known["prime256v1"] = known["secp256r1"]
	//Go's CurveID names (Caddy's {http.request.tls.curve} placeholder)
	known["curvep256"], known["curvep384"], known["curvep521"] = known["secp256r1"], known["secp384r1"], known["secp521r1"]
	for _, n := range []string{"ffdhe4096", "ffdhe6144", "ffdhe8192"} {
		known[n] = group{n, tlsprobe.KindClassic}
	}
}

// Read adds the lines of one log.
func (s *Stats) Read(r io.Reader) error {
	if s.groups == nil {
		s.groups, s.clients = map[string]int{}, map[string]*Client{}
	}
	br := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	for {
		part, more, err := br.ReadLine()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		//the rest of a very long line is dropped, the lines after it count
		if len(line)+len(part) <= maxLine {
			line = append(line, part...)
		}
		if !more {
			s.line(string(line))
			line = line[:0]
		}
	}
}

const maxLine = 1 << 20

func (s *Stats) line(l string) {
	s.Lines++
	got, offered := groupsOf(l)
	if got != nil && got.kind != tlsprobe.KindPQ && slices.ContainsFunc(offered, func(g group) bool { return g.kind == tlsprobe.KindPQ }) {
		s.OfferedPQGotClassic++
	}
	if len(offered) > 0 {
		s.Offered++
		for _, g := range offered {
			if g.kind == tlsprobe.KindPQ {
				s.OfferedPQ++
				break
			}
		}
	}
	if got == nil {
		return
	}
	s.WithTLS++
	s.groups[got.name]++
	pq := got.kind == tlsprobe.KindPQ
	if pq {
		s.PQ++
	}
	name := ClientOf(userAgent(l))
	c := s.clients[name]
	if c == nil {
		c = &Client{Name: name}
		s.clients[name] = c
	}
	c.Total++
	if pq {
		c.PQ++
	} else {
		c.Classic++
	}
}

// groupsOf finds the group a connection got and the list the client offered: groups joined by ":"
// are a list (nginx $ssl_curves), a group standing alone is the one negotiated ($ssl_curve)
func groupsOf(l string) (got *group, offered []group) {
	l = urlPartRe.ReplaceAllString(l, `""`)
	ms := groupRe.FindAllStringIndex(l, -1)
	gotEnd := -1
	for i := 0; i < len(ms); {
		j := i
		for j+1 < len(ms) && l[ms[j][1]:ms[j+1][0]] == ":" {
			j++
		}
		var run []group
		for _, m := range ms[i : j+1] {
			if g, ok := known[strings.ToLower(l[m[0]:m[1]])]; ok {
				run = append(run, g)
			}
		}
		//a list ends in ":" too when it has one group only
		list := j > i || (ms[j][1] < len(l) && l[ms[j][1]] == ':') || (ms[i][0] > 0 && l[ms[i][0]-1] == ':')
		switch {
		case len(run) == 0:
		case list:
			if offered == nil {
				offered = run
			}
		case got == nil:
			g := run[0]
			got = &g
			gotEnd = ms[j][1]
		case offered == nil:
			//a client that offered one group only: $ssl_curves without ":"
			offered = run
		}
		i = j + 1
	}
	//Caddy's numeric field names the group for sure, a group name elsewhere in the line (a path, a host) does not
	if m := curveNumRe.FindStringSubmatch(l); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 0xffff {
			if g, ok := known["0x"+strconv.FormatUint(uint64(n)|0x10000, 16)[1:]]; ok {
				got = &g
			}
		}
	}
	//HAProxy logs the offered groups as one hex run (%[ssl_fc_eclist_bin(1),hex]: 11EC001D0017), after the
	//negotiated group; taken only when every 4-digit part is a known group id
	if offered == nil && gotEnd >= 0 {
		for _, tok := range hexRunRe.FindAllString(l[gotEnd:], -1) {
			if run := hexGroups(tok); run != nil {
				offered = run
				break
			}
		}
	}
	return got, offered
}

func hexGroups(tok string) []group {
	if len(tok)%4 != 0 {
		return nil
	}
	var run []group
	for i := 0; i < len(tok); i += 4 {
		g, ok := known["0x"+strings.ToLower(tok[i:i+4])]
		if !ok {
			return nil
		}
		run = append(run, g)
	}
	return run
}

// userAgent is the last quoted text that looks like a User-Agent (combined log format, JSON logs)
func userAgent(l string) string {
	qs := quotedRe.FindAllStringSubmatch(l, -1)
	for i := len(qs) - 1; i >= 0; i-- {
		if uaRe.MatchString(qs[i][1]) {
			return qs[i][1]
		}
	}
	//a name without a version ("qshift-probe") in a text log: its last quoted field, unless that is the request
	if strings.HasPrefix(strings.TrimSpace(l), "{") || len(qs) == 0 {
		return ""
	}
	if v := qs[len(qs)-1][1]; v != "-" && !requestRe.MatchString(v) {
		return v
	}
	return ""
}

// ClientOf names a client family from a User-Agent, with the major version for browsers.
func ClientOf(ua string) string {
	if ua == "" {
		return "no User-Agent"
	}
	low := strings.ToLower(ua)
	for _, b := range []struct{ name, token string }{{"Edge", "Edg/"}, {"Opera", "OPR/"}, {"Samsung Internet", "SamsungBrowser/"}, {"Firefox", "Firefox/"}, {"Chrome", "Chrome/"}, {"Chrome", "CriOS/"}} {
		if i := strings.Index(ua, b.token); i >= 0 {
			return b.name + major(ua[i+len(b.token):])
		}
	}
	if i := strings.Index(ua, "Version/"); i >= 0 && strings.Contains(ua, "Safari/") {
		return "Safari" + major(ua[i+len("Version/"):])
	}
	for _, c := range []struct{ name, token string }{
		{"Googlebot", "googlebot"}, {"Bingbot", "bingbot"}, {"curl", "curl/"}, {"Wget", "wget/"}, {"Go", "go-http-client"},
		{"Python", "python"}, {"Python", "aiohttp"}, {"Java", "java/"}, {"Java", "apache-httpclient"}, {"OkHttp", "okhttp"},
		{"Node.js", "node"}, {"Node.js", "axios"}, {".NET", ".net"}, {"Ruby", "ruby"}, {"PHP", "guzzle"},
	} {
		if strings.Contains(low, c.token) {
			return c.name
		}
	}
	return strings.SplitN(ua, "/", 2)[0]
}

func major(v string) string {
	if m := majorRe.FindString(v); m != "" {
		return " " + m
	}
	return ""
}

// Done sorts the groups and clients for output.
func (s *Stats) Done() {
	s.Groups = []Count{}
	for n, c := range s.groups {
		k := tlsprobe.KindClassic
		for _, g := range known {
			if g.name == n {
				k = g.kind
				break
			}
		}
		s.Groups = append(s.Groups, Count{Name: n, Kind: k, Count: c})
	}
	sort.Slice(s.Groups, func(i, j int) bool {
		a, b := s.Groups[i], s.Groups[j]
		return a.Count > b.Count || a.Count == b.Count && a.Name < b.Name
	})
	s.Clients = s.Clients[:0]
	for _, c := range s.clients {
		s.Clients = append(s.Clients, *c)
	}
	sort.Slice(s.Clients, func(i, j int) bool {
		a, b := s.Clients[i], s.Clients[j]
		return a.Classic > b.Classic || a.Classic == b.Classic && (a.Total > b.Total || a.Total == b.Total && a.Name < b.Name)
	})
}
