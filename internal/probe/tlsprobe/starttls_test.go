package tlsprobe

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// serveMail is a mail server that speaks proto in plain text and then TLS with cfg; offer false leaves STARTTLS out
func serveMail(t *testing.T, proto string, offer bool, cfg *tls.Config) string {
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				read := func() string { l, _ := r.ReadString('\n'); return strings.TrimSpace(l) }
				switch proto {
				case StartTLSSMTP:
					say("220-mail.test ESMTP")
					say("220 ready")
					if !strings.HasPrefix(read(), "EHLO") {
						return
					}
					say("250-mail.test")
					say("250-SIZE 10240000")
					if offer {
						say("250-STARTTLS")
					}
					say("250 8BITMIME")
					if read() != "STARTTLS" {
						return
					}
					say("220 go ahead")
				case StartTLSIMAP:
					say("* OK [CAPABILITY IMAP4rev1 STARTTLS] ready")
					tag, _, _ := strings.Cut(read(), " ")
					say("* a line before the answer")
					if !offer {
						say(tag + " BAD unknown command")
						return
					}
					say(tag + " OK begin TLS")
				case StartTLSPOP3:
					say("+OK POP3 ready")
					if read() != "STLS" {
						return
					}
					if !offer {
						say("-ERR not here")
						return
					}
					say("+OK begin TLS")
				case StartTLSFTP:
					say("220-files.test FTP")
					say("   a banner line without a code")
					say("220 ready")
					if read() != "AUTH TLS" {
						return
					}
					if !offer {
						say("502 not here")
						return
					}
					say("234 AUTH TLS ok")
				case StartTLSPostgres:
					req := make([]byte, 8)
					if _, err := io.ReadFull(r, req); err != nil || !bytes.Equal(req, []byte{0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f}) {
						return
					}
					if !offer {
						_, _ = c.Write([]byte("N"))
						return
					}
					_, _ = c.Write([]byte("S"))
				case StartTLSLDAP:
					req := make([]byte, 31)
					if _, err := io.ReadFull(r, req); err != nil || !bytes.Contains(req, []byte("1.3.6.1.4.1.1466.20037")) {
						return
					}
					code := byte(0)
					if !offer {
						code = 2
					}
					//LDAPMessage { 1, ExtendedResponse { resultCode, matchedDN "", diagnosticMessage "" } } in long length form
					_, _ = c.Write([]byte{0x30, 0x81, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00})
				}
				_ = tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func TestStartTLS(t *testing.T) {
	cert := selfSigned(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	for _, proto := range []string{StartTLSSMTP, StartTLSIMAP, StartTLSPOP3, StartTLSFTP, StartTLSPostgres, StartTLSLDAP} {
		t.Run(proto, func(t *testing.T) {
			addr := serveMail(t, proto, true, cfg)
			now := time.Now()
			r, err := Probe(addr, Options{Timeout: 3 * time.Second, ServerName: "mail.test", Now: now, StartTLS: proto})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(groupNames(r), "X25519MLKEM768") || r.Default != "X25519MLKEM768" {
				t.Errorf("groups %v, default %q", groupNames(r), r.Default)
			}
			if len(r.Chain) == 0 {
				t.Error("certificate not read through STARTTLS")
			}
			if r.Software != nil {
				t.Error("a STARTTLS server got an HTTP software check")
			}
			fs := r.Findings(now)
			if len(fs) == 0 || fs[0].Location.Endpoint != proto+"://"+addr {
				t.Errorf("endpoint %q", fs[0].Location.Endpoint)
			}
		})
		t.Run(proto+" not offered", func(t *testing.T) {
			addr := serveMail(t, proto, false, cfg)
			_, err := Probe(addr, Options{Timeout: 3 * time.Second, StartTLS: proto})
			if !errors.Is(err, ErrNoStartTLS) {
				t.Errorf("err = %v, want ErrNoStartTLS", err)
			}
		})
	}
}

func TestStartTLSWrongServer(t *testing.T) {
	//a web server on the SMTP port: a clear error, not a hang
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	_, err = Probe(ln.Addr().String(), Options{Timeout: 2 * time.Second, StartTLS: StartTLSSMTP})
	if err == nil || !strings.Contains(err.Error(), "SMTP") {
		t.Errorf("err = %v", err)
	}
}

func TestStartTLSForPort(t *testing.T) {
	for port, want := range map[string]string{"25": "smtp", "587": "smtp", "143": "imap", "110": "pop3", "5432": "postgres", "389": "ldap", "21": "ftp", "443": "", "465": "", "636": "", "993": ""} {
		if got := StartTLSForPort(port); got != want {
			t.Errorf("%s: %q, want %q", port, got, want)
		}
	}
}
