package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNmapTargets(t *testing.T) {
	xmlText := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><address addr="10.0.0.5" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostnames><hostname name="mail.example.com" type="user"/><hostname name="host5.lan" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
<port protocol="tcp" portid="25"><state state="open"/><service name="smtp"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
<port protocol="tcp" portid="993"><state state="open"/><service name="imaps"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="9443"><state state="filtered"/><service name="https-alt"/></port>
<port protocol="udp" portid="443"><state state="open"/><service name="https"/></port>
</ports></host>
<host><address addr="2001:db8::7" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="110"><state state="open"/><service name="pop3"/></port></ports></host>
</nmaprun>`
	f := filepath.Join(t.TempDir(), "scan.xml")
	if err := os.WriteFile(f, []byte(xmlText), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := nmapTargets(f)
	if err != nil {
		t.Fatal(err)
	}
	want := []target{
		{"ssh", "mail.example.com:22"}, {"smtp", "mail.example.com:25"}, {"tls", "mail.example.com:443"},
		{"tls", "mail.example.com:993"}, {"tls", "mail.example.com:8443"}, {"pop3", "[2001:db8::7]:110"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if err := os.WriteFile(f, []byte("not xml"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := nmapTargets(f); err == nil {
		t.Error("bad file accepted")
	}
}
