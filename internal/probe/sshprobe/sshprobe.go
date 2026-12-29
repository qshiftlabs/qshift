// Package sshprobe reads the algorithm lists an SSH server offers (its KEXINIT message, sent in clear).
package sshprobe

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

const (
	msgKexInit   = 20
	maxPacket    = 256 * 1024
	maxBanner    = 255
	maxPreBanner = 50
	clientBanner = "SSH-2.0-qshift_probe\r\n"
)

// Result is what one SSH server offers.
type Result struct {
	Address  string   `json:"address"`
	Banner   string   `json:"banner"`
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostKeys"`
	Ciphers  []string `json:"ciphers"`
	MACs     []string `json:"macs"`
}

// Probe connects, swaps banners and reads the server's KEXINIT.
func Probe(addr string, timeout time.Duration) (*Result, error) {
	return ProbeWith(addr, &net.Dialer{Timeout: timeout})
}

// ProbeWith is Probe with a caller's dialer, whose Control can refuse addresses.
func ProbeWith(addr string, d *net.Dialer) (*Result, error) {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 8 * time.Second
		cp := *d
		cp.Timeout = timeout
		d = &cp
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(clientBanner)); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	banner := ""
	//servers may send other lines before the version line (RFC 4253 4.2)
	for i := 0; i < maxPreBanner; i++ {
		//ReadSlice stops at the buffer size, so a line without an end cannot grow memory
		b, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) || len(b) > maxBanner {
			return nil, errors.New("banner too long: not an SSH server?")
		}
		if err != nil {
			return nil, fmt.Errorf("no SSH banner: %w", err)
		}
		line := string(b)
		if strings.HasPrefix(line, "SSH-") {
			banner = strings.TrimRight(line, "\r\n")
			break
		}
	}
	if banner == "" {
		return nil, errors.New("no SSH banner")
	}
	payload, err := readPacket(br)
	if err != nil {
		return nil, err
	}
	res, err := parseKexInit(payload)
	if err != nil {
		return nil, err
	}
	res.Address = addr
	res.Banner = banner
	return res, nil
}

func readPacket(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, fmt.Errorf("no KEXINIT: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[0:4])
	pad := int(hdr[4])
	if n < 1 || n > maxPacket || pad >= int(n) {
		return nil, errors.New("bad SSH packet length")
	}
	rest := make([]byte, n-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return rest[:len(rest)-pad], nil
}

func parseKexInit(p []byte) (*Result, error) {
	if len(p) < 17 || p[0] != msgKexInit {
		return nil, errors.New("first packet is not KEXINIT")
	}
	p = p[17:] // message type and 16 byte cookie
	var lists [10][]string
	for i := range lists {
		if len(p) < 4 {
			return nil, errors.New("short KEXINIT")
		}
		l := binary.BigEndian.Uint32(p[0:4])
		if uint32(len(p)-4) < l {
			return nil, errors.New("short KEXINIT")
		}
		if l > 0 {
			lists[i] = strings.Split(string(p[4:4+l]), ",")
		}
		p = p[4+l:]
	}
	return &Result{Kex: lists[0], HostKeys: lists[1], Ciphers: union(lists[2], lists[3]), MACs: union(lists[4], lists[5])}, nil
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// WaitSSHSoftware is the Finding.WaitingOn of classic host keys: few SSH clients can use a post-quantum host key yet.
const WaitSSHSoftware = "SSH software"

// Key exchange names by kind. OpenSSH 9.9+ has mlkem768x25519-sha256, 8.5+ sntrup761x25519-sha512.
var (
	pqKexCNSA2 = []string{"mlkem1024nistp384-sha384"}
	pqKex      = []string{"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
	weakKex    = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-", "gss-gex-sha1-"}
	weakHost   = []string{"ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"}
	weakCipher = []string{"3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "des-cbc", "none"}
	weakMAC    = []string{"hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com"}
	//not attackable today, but below CNSA 2.0 (SHA-384 or stronger); still on by default in OpenSSH 10
	legacyMAC = []string{"hmac-sha1", "hmac-sha1-96", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64@openssh.com", "umac-64-etm@openssh.com"}
	pqHost    = []string{"ssh-mldsa87", "ssh-mldsa65", "ssh-mldsa44", "ssh-mldsa87-", "ssh-mldsa65-", "ssh-mldsa44-"}
)

// preferStandard keeps the ML-KEM methods when there are any, so the finding names the standardized ones
func preferStandard(names []string) []string {
	var std []string
	for _, n := range names {
		if strings.HasPrefix(n, "mlkem") {
			std = append(std, n)
		}
	}
	if len(std) > 0 {
		return std
	}
	return names
}

func pick(have, want []string) []string {
	var out []string
	for _, h := range have {
		for _, w := range want {
			if h == w || (strings.HasSuffix(w, "-") && strings.HasPrefix(h, w)) {
				out = append(out, h)
				break
			}
		}
	}
	return out
}

func without(have, drop []string) []string {
	var out []string
	for _, h := range have {
		if len(pick([]string{h}, drop)) == 0 {
			out = append(out, h)
		}
	}
	return out
}

// Findings grades what the server offers.
func (r *Result) Findings() []model.Finding {
	loc := model.Location{Endpoint: "ssh://" + r.Address}
	base := model.Finding{Kind: model.KindEndpoint, Location: loc, Confidence: "high", Snippet: r.Banner}
	var out []model.Finding
	add := func(id string, lvl model.Level, alg []string, prim, desc, fix string) {
		f := base
		f.RuleID, f.Level, f.Algorithm, f.Primitive, f.Description, f.Fix = id, lvl, strings.Join(alg, ", "), prim, desc, fix
		out = append(out, f)
	}
	kexOff := []string{"ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"}
	kex := without(r.Kex, kexOff)

	if c := pick(kex, pqKexCNSA2); len(c) > 0 {
		add("ssh-pq-kex-cnsa2", model.LevelOK, c, "key-agree", "Server offers CNSA 2.0 key exchange", "")
	} else if p := preferStandard(pick(kex, pqKex)); len(p) > 0 {
		add("ssh-pq-kex-below-cnsa2", model.LevelMedium, p, "key-agree", "Post-quantum key exchange is on, but CNSA 2.0 requires ML-KEM-1024",
			"Keep mlkem768x25519-sha256 first in KexAlgorithms; add an ML-KEM-1024 method once your SSH software ships one.")
	} else {
		add("ssh-no-pq-kex", model.LevelCritical, kex, "key-agree", "Key exchange is classic only: sessions recorded today can be decrypted later",
			"Upgrade to OpenSSH 9.9+ and put mlkem768x25519-sha256 first in KexAlgorithms (sntrup761x25519-sha512 from 8.5 also helps).")
	}
	if w := pick(kex, weakKex); len(w) > 0 {
		add("ssh-weak-kex", model.LevelHigh, w, "key-agree", "Server still offers SHA-1 or 1024-bit Diffie-Hellman key exchange", "Remove them from KexAlgorithms.")
	}
	if w := pick(r.HostKeys, weakHost); len(w) > 0 {
		add("ssh-weak-hostkey-alg", model.LevelHigh, w, "signature", "Server offers SHA-1 RSA or DSA host key signatures", "Remove ssh-rsa and ssh-dss from HostKeyAlgorithms; rsa-sha2-512 and ssh-ed25519 stay.")
	}
	if c := without(r.HostKeys, pqHost); len(pick(r.HostKeys, pqHost)) == 0 && len(c) > 0 {
		add("ssh-hostkey-classic", model.LevelCritical, c, "signature", "Host keys are RSA, ECDSA or Ed25519: quantum-vulnerable signatures",
			"Nothing urgent: few SSH clients can use a post-quantum host key yet. OpenSSH 10.6+ offers the hybrid ssh-mldsa44-ed25519 (10.7 also ssh-mldsa87-p384): add one next to the classic key when your clients run OpenSSH 10.6 or newer. Keep host keys easy to replace (SSH certificates make that easy).")
		out[len(out)-1].WaitingOn = WaitSSHSoftware
	}
	if w := pick(r.Ciphers, weakCipher); len(w) > 0 {
		add("ssh-weak-cipher", model.LevelHigh, w, "cipher", "Server offers weak ciphers", "Use only aes256-gcm@openssh.com, chacha20-poly1305@openssh.com, aes256-ctr.")
	}
	if w := pick(r.MACs, weakMAC); len(w) > 0 {
		add("ssh-weak-mac", model.LevelHigh, w, "mac", "Server offers MD5 MACs", "Use only hmac-sha2-512-etm@openssh.com and hmac-sha2-256-etm@openssh.com.")
	}
	if w := pick(r.MACs, legacyMAC); len(w) > 0 {
		add("ssh-legacy-mac", model.LevelMedium, w, "mac", "Server still offers SHA-1 or 64-bit MACs: not broken today, but below CNSA 2.0",
			"Set MACs to hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com (CNSA 2.0 wants SHA-384 or stronger: hmac-sha2-512).")
	}
	return out
}
