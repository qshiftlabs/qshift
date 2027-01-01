package tlsprobe

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Protocols that switch a plain connection to TLS (Options.StartTLS): STARTTLS in mail and LDAP,
// SSLRequest in PostgreSQL, AUTH TLS in FTP.
const (
	StartTLSSMTP     = "smtp"
	StartTLSIMAP     = "imap"
	StartTLSPOP3     = "pop3"
	StartTLSPostgres = "postgres"
	StartTLSLDAP     = "ldap"
	StartTLSFTP      = "ftp"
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
	case "5432":
		return StartTLSPostgres
	case "389":
		return StartTLSLDAP
	case "21":
		return StartTLSFTP
	}
	return ""
}

// ErrNoStartTLS is a server that answers but does not offer to switch to TLS.
var ErrNoStartTLS = errors.New("the server does not offer to switch to TLS (STARTTLS)")

// mail and FTP servers send a few lines of text per step; a longer line is not one of them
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

// startTLS speaks the plain part of a protocol up to the point where TLS starts.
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
	case StartTLSFTP:
		if _, err := ftpReply(r, "220"); err != nil {
			return err
		}
		if err := send("AUTH TLS"); err != nil {
			return err
		}
		if _, err := ftpReply(r, "234"); err != nil {
			if errors.Is(err, errOtherCode) {
				return ErrNoStartTLS
			}
			return err
		}
		return nil
	case StartTLSPostgres:
		//SSLRequest: length 8, code 80877103; the server answers one byte, S or N
		if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
			return err
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(conn, b); err != nil {
			return err
		}
		switch b[0] {
		case 'S':
			return nil
		case 'N':
			return ErrNoStartTLS
		}
		return fmt.Errorf("not a PostgreSQL server: it answered %q to SSLRequest", b)
	case StartTLSLDAP:
		return ldapStartTLS(conn)
	}
	return fmt.Errorf("unknown STARTTLS protocol %q", proto)
}

// errOtherCode is a well formed reply with another code than the one wanted
var errOtherCode = errors.New("other reply code")

// ftpReply reads one FTP reply ("220-..." lines up to "220 ...", RFC 959 4.2) and checks its code
func ftpReply(r *bufio.Reader, code string) ([]string, error) {
	var lines []string
	first := ""
	for {
		l, err := line(r)
		if err != nil {
			return nil, err
		}
		lines = append(lines, l)
		if len(lines) > 200 {
			return nil, errors.New("FTP reply too long")
		}
		if first == "" {
			if len(l) < 4 || l[3] != '-' && l[3] != ' ' || strings.Trim(l[:3], "0123456789") != "" {
				return nil, fmt.Errorf("not an FTP reply: %q", short(l))
			}
			first = l[:3]
			if l[3] == ' ' {
				break
			}
			continue
		}
		//a multi-line reply ends with its code and a space; lines between may be any text
		if strings.HasPrefix(l, first+" ") {
			break
		}
	}
	if first != code {
		return lines, fmt.Errorf("%w %s, wanted %s: %q", errOtherCode, first, code, short(lines[len(lines)-1]))
	}
	return lines, nil
}

// ldapStartTLS sends the StartTLS extended request (RFC 4511 4.14) and reads its answer
func ldapStartTLS(conn net.Conn) error {
	const oid = "1.3.6.1.4.1.1466.20037"
	//LDAPMessage { messageID 1, [APPLICATION 23] { [0] requestName } }
	req := append([]byte{0x30, byte(5 + 2 + len(oid)), 0x02, 0x01, 0x01, 0x77, byte(2 + len(oid)), 0x80, byte(len(oid))}, oid...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	msg, err := berRead(conn)
	if err != nil {
		return err
	}
	//inside: messageID, then the ExtendedResponse [APPLICATION 24] whose first part is the result code
	id, rest, err := berNext(msg)
	if err != nil || id.tag != 0x02 {
		return errors.New("not an LDAP answer")
	}
	resp, _, err := berNext(rest)
	if err != nil {
		return errors.New("not an LDAP answer")
	}
	if resp.tag != 0x78 {
		return fmt.Errorf("not an LDAP StartTLS answer (tag %#x)", resp.tag)
	}
	code, _, err := berNext(resp.body)
	if err != nil || code.tag != 0x0a || len(code.body) != 1 {
		return errors.New("not an LDAP StartTLS answer")
	}
	if code.body[0] != 0 {
		return ErrNoStartTLS
	}
	return nil
}

type berItem struct {
	tag  byte
	body []byte
}

// LDAP answers to StartTLS are small; anything bigger is not one
const maxBER = 64 << 10

// berRead reads one BER element (one-byte tag, short or long length) and returns its content
func berRead(r io.Reader) ([]byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	if h[0] != 0x30 {
		return nil, fmt.Errorf("not an LDAP answer (first byte %#x)", h[0])
	}
	n := int(h[1])
	if h[1]&0x80 != 0 {
		k := int(h[1] & 0x7f)
		if k == 0 || k > 4 {
			return nil, errors.New("not an LDAP answer (length)")
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range lb {
			n = n<<8 | int(b)
		}
	}
	if n < 0 || n > maxBER {
		return nil, errors.New("LDAP answer too long")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

// berNext splits the first BER element off b
func berNext(b []byte) (berItem, []byte, error) {
	if len(b) < 2 {
		return berItem{}, nil, errors.New("short BER")
	}
	tag, n, pos := b[0], int(b[1]), 2
	if b[1]&0x80 != 0 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 4 || len(b) < 2+k {
			return berItem{}, nil, errors.New("bad BER length")
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		pos += k
	}
	if n < 0 || len(b)-pos < n {
		return berItem{}, nil, errors.New("short BER")
	}
	return berItem{tag, b[pos : pos+n]}, b[pos+n:], nil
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
		return "", errors.New("line too long for a mail or FTP server")
	}
	return string(b), nil
}

func short(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}
