package fix

import (
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/scan/source"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func testSet(t *testing.T) *rules.Set {
	t.Helper()
	rs, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// the lines below are weak on purpose: they are what fix must rewrite
const nginxConf = `server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2; # old phones
    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA';
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers on;
}
`

func TestNginx(t *testing.T) {
	r := Config("site.conf", []byte(nginxConf), testSet(t), Options{})
	if len(r.Changes) != 3 || len(r.Manual) != 0 {
		t.Fatalf("changes %+v manual %+v", r.Changes, r.Manual)
	}
	got := string(r.Content)
	for _, want := range []string{
		"    ssl_protocols TLSv1.2 TLSv1.3; # old phones\n",
		"    ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;\n",
		"    ssl_ecdh_curve auto;\n",
		"    ssl_prefer_server_ciphers on;\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	//the rescan of the result has no high or critical finding left
	for _, f := range source.ScanFile("site.conf", "conf", r.Content, testSet(t).ForLanguage("conf")) {
		if f.Level == "critical" || f.Level == "high" {
			t.Errorf("left: %s line %d", f.RuleID, f.Location.Line)
		}
	}
	//a second run changes nothing
	if again := Config("site.conf", r.Content, testSet(t), Options{}); len(again.Changes) != 0 {
		t.Errorf("second run changed %+v", again.Changes)
	}
}

func TestApacheHAProxyOpenSSL(t *testing.T) {
	set := testSet(t)
	const note = "  # qshift fix: removed, the server's OpenSSL picks the groups (X25519MLKEM768 first from OpenSSL 3.5)"
	cases := []struct{ name, in, want string }{
		{"ssl.conf", "SSLProtocol all -SSLv3 +TLSv1\r\n", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\r\n"},
		{"ssl.conf", "  SSLCipherSuite HIGH:!aNULL:RC4-SHA\n", "  SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20\n"},
		{"ssl.conf", "SSLOpenSSLConfCmd ECDHParameters X25519\n", "# SSLOpenSSLConfCmd ECDHParameters X25519" + note + "\n"},
		{"ssl.conf", "  SSLOpenSSLConfCmd Curves X25519:secp384r1\n", "  # SSLOpenSSLConfCmd Curves X25519:secp384r1" + note + "\n"},
		{"haproxy.cfg", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets\n", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n"},
		{"haproxy.cfg", "frontend f\n    bind :443 ssl crt /etc/x.pem curves X25519:P-256\n", "frontend f\n    bind :443 ssl crt /etc/x.pem\n"},
		{"haproxy.cfg", "    ssl-default-bind-ciphers ECDHE+AESGCM:DES-CBC3-SHA\n", "    ssl-default-bind-ciphers ECDHE+AESGCM:ECDHE+CHACHA20\n"},
		{"openssl.cnf", "[system_default_sect]\nGroups = X25519:P-256\n", "[system_default_sect]\n# Groups = X25519:P-256" + note + "\n"},
		{"10-ssl.conf", "ssl_min_protocol = TLSv1\n", "ssl_min_protocol = TLSv1.2\n"},
		{"main.cf", "smtpd_tls_protocols = >=TLSv1\n", "smtpd_tls_protocols = >=TLSv1.2\n"},
	}
	for _, c := range cases {
		r := Config(c.name, []byte(c.in), set, Options{})
		if string(r.Content) != c.want || len(r.Changes) != 1 {
			t.Errorf("%s %q: got %q, changes %+v manual %+v", c.name, c.in, r.Content, r.Changes, r.Manual)
		}
	}
}

func TestLeftAlone(t *testing.T) {
	set := testSet(t)
	for _, in := range []string{
		//filled from a template
		"ssl_protocols {{ nginx_ssl_protocols }} TLSv1;\n",
		"ssl_ecdh_curve ${CURVES};\n",
		//suppressed on purpose
		"ssl_protocols TLSv1 TLSv1.2; # qshift:ignore conf-tls-old legacy scanners at the plant\n",
		//already fine
		"ssl_ecdh_curve X25519MLKEM768:X25519;\nssl_protocols TLSv1.2 TLSv1.3;\n",
	} {
		r := Config("site.conf", []byte(in), set, Options{})
		if len(r.Changes) != 0 || string(r.Content) != in {
			t.Errorf("%q changed: %+v", in, r.Changes)
		}
	}
	r := Config("site.conf", []byte("ssl_protocols {{ p }} TLSv1;\n"), set, Options{})
	if len(r.Manual) != 1 || !strings.Contains(r.Manual[0].Reason, "template") {
		t.Errorf("template line not reported: %+v", r.Manual)
	}
}

func TestChecklist(t *testing.T) {
	r := Config("site.conf", []byte(nginxConf), testSet(t), Options{})
	c := strings.Join(Checklist(r.Changes), "\n")
	for _, want := range []string{"OpenSSL 3.5", "nginx -t", "qshift probe"} {
		if !strings.Contains(c, want) {
			t.Errorf("checklist lacks %q:\n%s", want, c)
		}
	}
	if Checklist(nil) != nil {
		t.Error("no changes, no checklist")
	}
}

func TestOpenSSL35KeepsTheList(t *testing.T) {
	set := testSet(t)
	o := Options{OpenSSL35: true}
	for _, c := range []struct{ name, in, want string }{
		{"site.conf", "ssl_ecdh_curve X25519:prime256v1;\n", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"},
		{"ssl.conf", "SSLOpenSSLConfCmd ECDHParameters X25519\n", "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n"},
		{"haproxy.cfg", "frontend f\n    bind :443 ssl crt /etc/x.pem curves X25519:P-256\n", "frontend f\n    bind :443 ssl crt /etc/x.pem curves X25519MLKEM768:X25519:P-256\n"},
		{"openssl.cnf", "[s]\nGroups = X25519:P-256\n", "[s]\nGroups = X25519MLKEM768:X25519:P-256\n"},
	} {
		r := Config(c.name, []byte(c.in), set, o)
		if string(r.Content) != c.want {
			t.Errorf("%s: got %q want %q", c.name, r.Content, c.want)
		}
	}
	r := Config("site.conf", []byte("ssl_ecdh_curve X25519;\n"), set, o)
	if c := strings.Join(Checklist(r.Changes), "\n"); !strings.Contains(c, "OpenSSL 3.5 or newer") || !strings.Contains(c, "will not start") {
		t.Errorf("pinned list without the OpenSSL warning: %s", c)
	}
	r = Config("site.conf", []byte("ssl_ecdh_curve X25519;\n"), set, Options{})
	if c := strings.Join(Checklist(r.Changes), "\n"); !strings.Contains(c, "nothing stops working") {
		t.Errorf("removed list checklist: %s", c)
	}
}

func TestChecklistRemovedLine(t *testing.T) {
	r := Config("openssl.cnf", []byte("[system_default_sect]\nGroups = P-256:P-384\n"), testSet(t), Options{})
	if len(r.Changes) != 1 {
		t.Fatalf("%+v %+v", r.Changes, r.Manual)
	}
	if c := strings.Join(Checklist(r.Changes), "\n"); !strings.Contains(c, "nothing stops working") || strings.Contains(c, "will not start") {
		t.Errorf("checklist: %s", c)
	}
}

// a comment that plans the group is no list that names it
func TestChecklistComment(t *testing.T) {
	c := Change{RuleID: "conf-groups-no-pq", Server: "nginx", Before: "ssl_ecdh_curve X25519; # TODO X25519MLKEM768", After: "ssl_ecdh_curve auto; # TODO X25519MLKEM768"}
	if got := strings.Join(Checklist([]Change{c}), "\n"); strings.Contains(got, "--openssl35") || !strings.Contains(got, "were removed") {
		t.Error(got)
	}
}

// lines where changing one setting would break or switch off something else are left to the reader
func TestLeavesWhatItWouldBreak(t *testing.T) {
	for _, c := range []struct{ name, in string }{
		{"two directives", "ssl_conf_command Groups P-256; ssl_verify_client on;\n"},
		{"closing brace", "location / { ssl_conf_command Groups P-256; }\n"},
		{"apache lines", "SSLCipherSuite ECDHE+AESGCM:RC4-SHA:\\\n  AES128-SHA\n"},
		{"apache protocol lines", "SSLProtocol TLSv1 \\\n  +TLSv1.2\n"},
		{"openssl lines", "Groups = X25519:\\\nP-256\n"},
		{"haproxy max", "  ssl-default-bind-options ssl-min-ver TLSv1.0 ssl-max-ver TLSv1.1\n"},
		{"caddy max", "tls {\n  protocols tls1.0 tls1.1\n}\n"},
		{"placeholder", "ssl_protocols TLSv1 %%PROTOCOLS%%;\n"},
	} {
		for _, o := range []Options{{}, {OpenSSL35: true}} {
			if o.OpenSSL35 && c.name == "two directives" {
				continue
			}
			r := Config("site.conf", []byte(c.in), testSet(t), o)
			if string(r.Content) != c.in || len(r.Changes) != 0 {
				t.Errorf("%s: changed to %q", c.name, r.Content)
			}
			if len(r.Manual) == 0 {
				t.Errorf("%s: not listed for the reader", c.name)
			}
		}
	}
	//a Caddyfile has other names for the groups
	in := "tls {\n  curves x25519 secp256r1\n}\n"
	if r := Config("Caddyfile", []byte(in), testSet(t), Options{OpenSSL35: true}); string(r.Content) != in || len(r.Manual) != 1 {
		t.Errorf("caddy curves: %q %+v", r.Content, r.Manual)
	}
	//with the list kept the other directive on the line stays as it is
	r := Config("site.conf", []byte("ssl_conf_command Groups P-256; ssl_verify_client on;\n"), testSet(t), Options{OpenSSL35: true})
	if got := string(r.Content); got != "ssl_conf_command Groups X25519MLKEM768:P-256; ssl_verify_client on;\n" {
		t.Errorf("openssl35: %q", got)
	}
	code := "package a\n\nimport \"crypto/tls\"\n\nfunc f(c *tls.Config, old bool) {\n\tif old {\n\t\t//for the old device\n\t\tc.MinVersion = tls.VersionTLS10\n\t}\n\tif old { c.MinVersion = tls.VersionTLS10 }\n}\n"
	if r := GoCode("a.go", []byte(code), testSet(t), true); string(r.Content) != code || len(r.Manual) != 2 {
		t.Errorf("go under a condition: %q %+v", r.Content, r.Manual)
	}
}
