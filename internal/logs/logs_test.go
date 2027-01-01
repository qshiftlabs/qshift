package logs

import (
	"strings"
	"testing"
)

const sample = `1.2.3.4 [14/Dec/2026:10:00:00 +0000] "GET / HTTP/2.0" 200 "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36" TLSv1.3 X25519MLKEM768 X25519MLKEM768:X25519:prime256v1:secp384r1
1.2.3.5 [14/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 "curl/8.5.0" TLSv1.3 X25519 X25519:prime256v1:secp384r1
1.2.3.6 [14/Dec/2026:10:00:02 +0000] "GET / HTTP/2.0" 200 "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1" TLSv1.3 prime256v1 X25519:prime256v1
1.2.3.7 [14/Dec/2026:10:00:03 +0000] "GET / HTTP/2.0" 200 "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0" TLSv1.3 0x11ec 0x11ec:X25519
1.2.3.8 [14/Dec/2026:10:00:04 +0000] "GET /health HTTP/1.1" 200 "-" - - -
1.2.3.10 [14/Dec/2026:10:00:06 +0000] "HEAD / HTTP/1.1" 200 "qshift-probe" TLSv1.3 0x11ec 0x11ec
{"ts":1765706400,"request":{"headers":{"User-Agent":["Go-http-client/2.0"]}},"tls":{"curve":"x25519"}}
1.2.3.9 [14/Dec/2026:10:00:05 +0000] "GET /x?id=0x1234 HTTP/1.1" 404 "python-requests/2.32" TLSv1.2 secp384r1 secp384r1:
`

func TestRead(t *testing.T) {
	var s Stats
	if err := s.Read(strings.NewReader(sample)); err != nil {
		t.Fatal(err)
	}
	s.Done()
	if s.Lines != 8 || s.WithTLS != 7 || s.PQ != 3 {
		t.Fatalf("lines %d, with group %d, pq %d", s.Lines, s.WithTLS, s.PQ)
	}
	want := map[string]int{"X25519MLKEM768": 3, "x25519": 2, "secp256r1": 1, "secp384r1": 1}
	for _, g := range s.Groups {
		if want[g.Name] != g.Count {
			t.Errorf("group %s %d, want %d", g.Name, g.Count, want[g.Name])
		}
		delete(want, g.Name)
	}
	if len(want) > 0 {
		t.Errorf("missing groups %v", want)
	}
	if s.Offered != 6 || s.OfferedPQ != 3 {
		t.Errorf("offered %d, pq %d", s.Offered, s.OfferedPQ)
	}
	clients := map[string]Client{}
	for _, c := range s.Clients {
		clients[c.Name] = c
	}
	for name, pq := range map[string]int{"Chrome 143": 1, "Firefox 146": 1, "curl": 0, "Safari 17": 0, "Go": 0, "Python": 0, "qshift-probe": 1} {
		c, ok := clients[name]
		if !ok || c.Total != 1 || c.PQ != pq {
			t.Errorf("client %s: %+v", name, c)
		}
	}
	if s.Clients[len(s.Clients)-1].Classic != 0 {
		t.Errorf("classic clients come first: %+v", s.Clients)
	}
}

// what HAProxy 3.0 with OpenSSL 3.5 wrote for %[ssl_fc_curve] %[ssl_fc_eclist_bin(1),hex]
const haproxyLog = `172.18.0.1 [14/Dec/2026:12:46:58.602] "GET https://172.18.0.2:4443/ HTTP/2.0" 200 "curl/8.18 default" TLSv1.3 X25519MLKEM768 11EC001D0017001E0018001901000101
172.18.0.1 [14/Dec/2026:12:46:58.621] "GET https://172.18.0.2:4443/ HTTP/2.0" 200 "curl/8.18 x25519" TLSv1.3 X25519 001D
172.18.0.1 [14/Dec/2026:12:46:58.638] "GET https://172.18.0.2:4443/ HTTP/2.0" 200 "curl/8.18 p256" TLSv1.3 SECP256R1 0017
172.18.0.1 [14/Dec/2026:12:46:59.001] "GET /a?id=0017 HTTP/2.0" 200 "curl/8.18" TLSv1.3 X25519 DEADBEEF
`

func TestHAProxy(t *testing.T) {
	var s Stats
	if err := s.Read(strings.NewReader(haproxyLog)); err != nil {
		t.Fatal(err)
	}
	s.Done()
	if s.WithTLS != 4 || s.PQ != 1 || s.Offered != 3 || s.OfferedPQ != 1 {
		t.Fatalf("with group %d, pq %d, offered %d, offered pq %d", s.WithTLS, s.PQ, s.Offered, s.OfferedPQ)
	}
	if s.Groups[0].Name != "x25519" || s.Groups[0].Count != 2 {
		t.Errorf("groups %+v", s.Groups)
	}
}

// what Caddy built from caddyserver/caddy#8407 wrote (tls.curve: 4588 X25519MLKEM768, 29 X25519, 23 P-256),
// the last line with a group name in its path
const caddyLog = `{"level":"info","ts":1797254713.1050127,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"::1","remote_port":"39308","client_ip":"::1","proto":"HTTP/2.0","method":"GET","host":"localhost:9444","uri":"/","headers":{"Accept":["*/*"],"User-Agent":["curl/8 default"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"localhost","ech":false,"curve":4588}},"bytes_read":0,"user_id":"","duration":0.000101315,"size":20,"status":200}
{"level":"info","ts":1797254713.11927,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"::1","remote_port":"39314","client_ip":"::1","proto":"HTTP/2.0","method":"GET","host":"localhost:9444","uri":"/","headers":{"User-Agent":["curl/8 X25519"],"Accept":["*/*"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"localhost","ech":false,"curve":29}},"bytes_read":0,"user_id":"","duration":0.000068346,"size":12,"status":200}
{"level":"info","ts":1797254713.1325767,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"::1","remote_port":"39318","client_ip":"::1","proto":"HTTP/2.0","method":"GET","host":"localhost:9444","uri":"/","headers":{"User-Agent":["curl/8 P-256"],"Accept":["*/*"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"localhost","ech":false,"curve":23}},"bytes_read":0,"user_id":"","duration":0.000075956,"size":15,"status":200}
{"level":"info","ts":1797254713.1325767,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"::1","remote_port":"39318","client_ip":"::1","proto":"HTTP/2.0","method":"GET","host":"localhost:9444","uri":"/docs/x25519mlkem768","headers":{"User-Agent":["curl/8 P-256"],"Accept":["*/*"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"localhost","ech":false,"curve":23}},"bytes_read":0,"user_id":"","duration":0.000075956,"size":15,"status":200}
`

func TestCaddy(t *testing.T) {
	var s Stats
	if err := s.Read(strings.NewReader(caddyLog)); err != nil {
		t.Fatal(err)
	}
	s.Done()
	if s.WithTLS != 4 || s.PQ != 1 || s.Offered != 0 {
		t.Fatalf("with group %d, pq %d, offered %d", s.WithTLS, s.PQ, s.Offered)
	}
	want := map[string]int{"X25519MLKEM768": 1, "x25519": 1, "secp256r1": 2}
	for _, g := range s.Groups {
		if want[g.Name] != g.Count {
			t.Errorf("group %s: %d, want %d", g.Name, g.Count, want[g.Name])
		}
	}
	//a Caddy without the field logs no group: the path is not a group
	var old Stats
	_ = old.Read(strings.NewReader(`{"level":"info","ts":1797254713.1050127,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"::1","remote_port":"39308","client_ip":"::1","proto":"HTTP/2.0","method":"GET","host":"localhost:9444","uri":"/docs/x25519","headers":{"Accept":["*/*"],"User-Agent":["curl/8 old caddy"]},"tls":{"resumed":false,"version":772,"cipher_suite":4865,"proto":"h2","server_name":"localhost","ech":false}},"bytes_read":0,"user_id":"","duration":0.000101315,"size":20,"status":200}`))
	if old.WithTLS != 0 {
		t.Errorf("old Caddy line counted as %d with a group", old.WithTLS)
	}
	//the placeholder uses Go's names
	got, _ := groupsOf(`::1 "GET / HTTP/2.0" 200 "curl/8" CurveP256`)
	if got == nil || got.name != "secp256r1" {
		t.Errorf("CurveP256 read as %v", got)
	}
}

func TestGroupNameInURL(t *testing.T) {
	for _, l := range []string{
		`1.2.3.4 - - [14/Dec/2026:10:00:00 +0000] "GET /docs/x25519mlkem768 HTTP/1.1" 200 5 "https://example.com/x25519mlkem768" "Mozilla/5.0 Chrome/131.0" X25519 X25519:secp256r1`,
		`{"uri":"/x25519mlkem768","referer":"https://a/X25519MLKEM768","ssl_curve":"X25519","ssl_curves":"X25519:secp256r1"}`,
	} {
		got, offered := groupsOf(l)
		if got == nil || got.name != "x25519" || len(offered) != 2 {
			t.Errorf("%s: got %v, offered %v", l, got, offered)
		}
	}
}

func TestClientOf(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0": "Edge 143",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                          "Googlebot",
		"okhttp/4.12.0":     "OkHttp",
		"Java/21.0.2":       "Java",
		"SomeAgent/1.0 (x)": "SomeAgent",
		"":                  "no User-Agent",
	} {
		if got := ClientOf(ua); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
}

func TestServerPicksClassic(t *testing.T) {
	var s Stats
	in := strings.Repeat(`1.2.3.4 - - "GET / HTTP/1.1" 200 X25519 X25519MLKEM768:X25519 "curl/8"`+"\n", 9) +
		strings.Repeat("x", 3<<20) + "\n" + `1.2.3.4 - - "GET / HTTP/1.1" 200 X25519MLKEM768 X25519MLKEM768:X25519 "curl/8"` + "\n"
	if err := s.Read(strings.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	s.Done()
	if s.Lines != 11 || s.PQ != 1 || s.OfferedPQ != 10 || s.OfferedPQGotClassic != 9 {
		t.Errorf("%+v", s)
	}
	var none Stats
	if none.Read(strings.NewReader("a\n")); true {
		none.Done()
	}
	if none.Groups == nil {
		t.Error("groups must be a list, also when empty")
	}
}
