package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestQUICInitialKeys(t *testing.T) {
	//RFC 9001 appendix A.1
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	for _, c := range []struct{ side, key, iv, hp string }{
		{"client in", "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{"server in", "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"},
	} {
		initial, _ := sideSecret(dcid, c.side)
		key, _ := expandLabel(initial, "quic key", 16)
		iv, _ := expandLabel(initial, "quic iv", 12)
		hp, _ := expandLabel(initial, "quic hp", 16)
		if hex.EncodeToString(key) != c.key || hex.EncodeToString(iv) != c.iv || hex.EncodeToString(hp) != c.hp {
			t.Errorf("%s: key %x iv %x hp %x", c.side, key, iv, hp)
		}
	}
}

func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1<<62 - 1} {
		b := appendVarint(nil, v)
		got, n, ok := readVarint(b)
		if !ok || got != v || n != len(b) {
			t.Errorf("%d: got %d n %d ok %v", v, got, n, ok)
		}
	}
	//RFC 9000 A.1 examples
	for in, want := range map[string]uint64{"c2197c5eff14e88c": 151288809941952652, "9d7f3e7d": 494878333, "7bbd": 15293, "25": 37} {
		b, _ := hex.DecodeString(in)
		if got, _, _ := readVarint(b); got != want {
			t.Errorf("%s: %d", in, got)
		}
	}
}

func TestAltSvcH3(t *testing.T) {
	for _, c := range []struct {
		vals []string
		want string
	}{
		{[]string{`h3=":443"; ma=86400, h3-29=":443"; ma=86400`}, "443"},
		{[]string{`h2=":443"`, `h3=":8443"`}, "8443"},
		{[]string{`h3-29=":443"`}, ""},
		{[]string{`h3="other.example:443"`}, ""},
		{[]string{`h3="Example.com:443"`}, "443"},
		{[]string{`clear`}, ""},
		{[]string{`h3=":0"`, `h3=":99999"`}, ""},
	} {
		if got := altSvcH3(c.vals, "example.com."); got != c.want {
			t.Errorf("%v: %q, want %q", c.vals, got, c.want)
		}
	}
}

func TestQUICPacketRoundTrip(t *testing.T) {
	dcid, scid := []byte("12345678"), []byte("abcdefgh")
	ck, _ := quicInitialKeys(dcid, "client in")
	ch := bytes.Repeat([]byte{7}, 1500)
	pkts := quicInitialPackets(ck, dcid, scid, []byte("tok"), ch)
	if len(pkts) != 2 {
		t.Fatalf("%d packets", len(pkts))
	}
	var s cryptoStream
	for _, p := range pkts {
		if len(p) < quicMinDatagram {
			t.Errorf("datagram of %d bytes", len(p))
		}
		d, err := openDatagram(p, ck)
		if err != nil || len(d.payloads) != 1 {
			t.Fatalf("open: %v %d", err, len(d.payloads))
		}
		if err := s.frames(d.payloads[0]); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(s.contiguous(), ch) {
		t.Error("ClientHello not rebuilt")
	}
}

func TestQUICClose(t *testing.T) {
	var s cryptoStream
	p := []byte{0x1c}
	p = appendVarint(p, 0x128)
	p = appendVarint(p, 0x06)
	p = appendVarint(p, 4)
	p = append(p, "nope"...)
	err := s.frames(p)
	if err == nil || !strings.Contains(err.Error(), "TLS alert 40") || !strings.Contains(err.Error(), "nope") {
		t.Errorf("%v", err)
	}
}

// quicServer answers client Initials with a real ServerHello from Go's QUIC TLS server
func quicServer(t *testing.T, curves []tls.CurveID, retry bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP:", err)
	}
	t.Cleanup(func() { pc.Close() })
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h3"}, CurvePreferences: curves, MinVersion: tls.VersionTLS13}
	go func() {
		buf := make([]byte, 65536)
		var s cryptoStream
		retried := false
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			dcid := slicesClone(b[6 : 6+int(b[5])])
			scid := slicesClone(b[7+len(dcid) : 7+len(dcid)+int(b[6+len(dcid)])])
			if retry && !retried {
				retried = true
				var r []byte
				r = append(r, 0xf0)
				r = binary.BigEndian.AppendUint32(r, quicVersion1)
				r = append(r, byte(len(scid)))
				r = append(r, scid...)
				r = append(r, 8)
				r = append(r, "retrysid"...)
				r = append(r, "token-1"...)
				r = append(r, make([]byte, 16)...)
				pc.WriteTo(r, from)
				continue
			}
			if retry && string(dcid) != "retrysid" {
				continue
			}
			ck, _ := quicInitialKeys(dcid, "client in")
			d, err := openDatagram(b, ck)
			if err != nil || len(d.payloads) == 0 {
				continue
			}
			for _, p := range d.payloads {
				s.frames(p)
			}
			ch := s.contiguous()
			if len(ch) < 4 || len(ch) < 4+(int(ch[1])<<16|int(ch[2])<<8|int(ch[3])) {
				continue
			}
			qs := tls.QUICServer(&tls.QUICConfig{TLSConfig: cfg})
			if err := qs.Start(context.Background()); err != nil {
				return
			}
			var sh []byte
			handle := func() {
				for {
					e := qs.NextEvent()
					switch e.Kind {
					case tls.QUICNoEvent:
						return
					case tls.QUICTransportParametersRequired:
						qs.SetTransportParameters(append(appendVarint(nil, 0x00), append(appendVarint(nil, uint64(len(dcid))), dcid...)...))
					case tls.QUICWriteData:
						if e.Level == tls.QUICEncryptionLevelInitial {
							sh = append(sh, e.Data...)
						}
					}
				}
			}
			if err := qs.HandleData(tls.QUICEncryptionLevelInitial, ch); err != nil {
				return
			}
			handle()
			sk, _ := quicInitialKeys(dcid, "server in")
			for _, p := range quicInitialPackets(sk, scid, []byte("serverid"), nil, sh) {
				pc.WriteTo(p, from)
			}
			qs.Close()
			return
		}
	}()
	return pc.LocalAddr().String()
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

func TestProbeHTTP3(t *testing.T) {
	opts := Options{Timeout: 3 * time.Second, ServerName: "localhost"}
	if r := ProbeHTTP3(quicServer(t, nil, false), opts); r.Error != "" || r.Group != "X25519MLKEM768" || !r.PQ {
		t.Errorf("default: %+v", r)
	}
	if r := ProbeHTTP3(quicServer(t, []tls.CurveID{tls.X25519}, false), opts); r.Error != "" || !strings.EqualFold(r.Group, "X25519") || r.PQ {
		t.Errorf("classic: %+v", r)
	}
	if r := ProbeHTTP3(quicServer(t, nil, true), opts); r.Error != "" || !r.PQ {
		t.Errorf("after Retry: %+v", r)
	}
	//nothing listening
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := pc.LocalAddr().String()
	pc.Close()
	if r := ProbeHTTP3(addr, Options{Timeout: 600 * time.Millisecond}); r.Error == "" {
		t.Errorf("closed port: %+v", r)
	}
}

func TestHTTP3Finding(t *testing.T) {
	r := &Result{Address: "example.com:443", defaultID: 0x11ec, versions: map[uint16]bool{VersionTLS13: true}, HTTP3: &HTTP3{Address: "example.com:443", Group: "X25519"}}
	var hit bool
	for _, f := range r.Findings(time.Now()) {
		if f.RuleID == "tls-http3-classic" {
			hit = f.Location.Endpoint == "quic://example.com:443"
		}
	}
	if !hit {
		t.Error("no tls-http3-classic on quic://")
	}
	r.HTTP3.Group, r.HTTP3.PQ = "X25519MLKEM768", true
	for _, f := range r.Findings(time.Now()) {
		if f.RuleID == "tls-http3-classic" {
			t.Error("finding while QUIC is post-quantum")
		}
	}
}
