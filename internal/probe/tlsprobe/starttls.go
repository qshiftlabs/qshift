package tlsprobe

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Mail protocols that switch a plain connection to TLS with STARTTLS (Options.StartTLS).
const (
	StartTLSSMTP = "smtp"
	StartTLSIMAP = "imap"
	StartTLSPOP3 = "pop3"
)

// StartTLSForPort is the STARTTLS protocol usually spoken on a port, "" for ports that start with TLS.
func StartTLSForPort(port string) string {
	switch port {
	case "25", "587":
		return StartTLSSMTP
	case "143":
		return StartTLSIMAP
	case "110":
		return StartTLSPOP3
	}
	return ""
}

// ErrNoStartTLS is a mail server that answers but does not offer STARTTLS.
var ErrNoStartTLS = errors.New("the server does not offer STARTTLS")

// mail servers send a few lines of text per step; a longer line is not a mail server
const maxLine = 4096

// dial opens one connection to addr, already switched to TLS when opts.StartTLS names a protocol.
func dial(opts Options, addr string) (net.Conn, error) {
	conn, err := opts.Dialer.Dial("tcp", addr)
	if err != nil || opts.StartTLS == "" {
		return conn, err
	}
	_ = conn.SetDeadline(time.Now().Add(opts.Timeout))
	if err := startTLS(conn, opts.StartTLS); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// dialTLS is a full TLS handshake over dial.
func dialTLS(opts Options, addr string, cfg *tls.Config) (*tls.Conn, error) {
	raw, err := dial(opts, addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, cfg)
	_ = conn.SetDeadline(time.Now().Add(opts.Timeout))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// startTLS speaks the plain text part of a mail protocol up to the point where TLS starts.
func startTLS(conn net.Conn, proto string) error {
	r := bufio.NewReaderSize(conn, maxLine)
	send := func(s string) error {
		_, err := conn.Write([]byte(s + "\r\n"))
		return err
	}
	switch proto {
	case StartTLSSMTP:
		if _, err := smtpReply(r, "220"); err != nil {
			return err
		}
		if err := send("EHLO qshift.invalid"); err != nil {
			return err
		}
		lines, err := smtpReply(r, "250")
		if err != nil {
			return err
		}
		offered := false
		for _, l := range lines {
			if strings.EqualFold(strings.TrimSpace(l[4:]), "STARTTLS") {
				offered = true
			}
		}
		if !offered {
			return ErrNoStartTLS
		}
		if err := send("STARTTLS"); err != nil {
			return err
		}
		_, err = smtpReply(r, "220")
		return err
	case StartTLSIMAP:
		l, err := line(r)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, "* OK") && !strings.HasPrefix(l, "* PREAUTH") {
			return fmt.Errorf("not an IMAP greeting: %q", short(l))
		}
		if err := send("q1 STARTTLS"); err != nil {
			return err
		}
		for {
			l, err := line(r)
			if err != nil {
				return err
			}
			if strings.HasPrefix(l, "q1 ") {
				if strings.HasPrefix(l, "q1 OK") {
					return nil
				}
				return ErrNoStartTLS
			}
		}
	case StartTLSPOP3:
		l, err := line(r)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, "+OK") {
			return fmt.Errorf("not a POP3 greeting: %q", short(l))
		}
		if err := send("STLS"); err != nil {
			return err
		}
		l, err = line(r)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, "+OK") {
			return ErrNoStartTLS
		}
		return nil
	}
	return fmt.Errorf("unknown STARTTLS protocol %q", proto)
}

// smtpReply reads one (multi-line) SMTP reply and checks its code.
func smtpReply(r *bufio.Reader, code string) ([]string, error) {
	var lines []string
	for {
		l, err := line(r)
		if err != nil {
			return nil, err
		}
		if len(l) < 4 || l[:3] != code || (l[3] != '-' && l[3] != ' ') {
			return nil, fmt.Errorf("unexpected SMTP reply (wanted %s): %q", code, short(l))
		}
		lines = append(lines, l)
		if l[3] == ' ' {
			return lines, nil
		}
		if len(lines) > 100 {
			return nil, errors.New("SMTP reply too long")
		}
	}
}

// line reads one line without its line ending.
func line(r *bufio.Reader) (string, error) {
	b, isPrefix, err := r.ReadLine()
	if err != nil {
		return "", err
	}
	if isPrefix {
		return "", errors.New("line too long for a mail server")
	}
	return string(b), nil
}

func short(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}
