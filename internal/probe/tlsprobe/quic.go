package tlsprobe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HTTP3 is one QUIC handshake, made when the HTTPS answer advertises HTTP/3 (Alt-Svc h3).
// Browsers switch to HTTP/3 once they see that header, and the QUIC listener can run its own TLS settings.
type HTTP3 struct {
	Address string `json:"address"`
	// Group is what a browser-like client offering X25519MLKEM768 first gets, "" when the handshake failed
	Group string `json:"group,omitempty"`
	PQ    bool   `json:"pq"`
	Error string `json:"error,omitempty"`
}

const (
	quicVersion1 = 0x00000001
	//every datagram carrying a client Initial is padded to at least this (RFC 9000 14.1)
	quicMinDatagram = 1200
	quicMaxRead     = 64 << 10
	quicConnIDLen   = 8
)

// initial salt of QUIC version 1 (RFC 9001 5.2)
var quicInitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// altSvcH3 is the UDP port an Alt-Svc header offers HTTP/3 on, for the same host; "" when it offers none
func altSvcH3(values []string, host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, v := range values {
		for _, alt := range strings.Split(v, ",") {
			alt, _, _ = strings.Cut(strings.TrimSpace(alt), ";")
			proto, val, ok := strings.Cut(alt, "=")
			if !ok || strings.TrimSpace(proto) != "h3" {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			h, port, err := net.SplitHostPort(val)
			if err != nil {
				continue
			}
			//another host is another server: only the same one is checked
			if h != "" && strings.TrimSuffix(strings.ToLower(h), ".") != host {
				continue
			}
			if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
				return port
			}
		}
	}
	return ""
}

// ProbeHTTP3 does one QUIC version 1 handshake at the UDP address addr, offering X25519MLKEM768 first like
// a browser, and reads the group the server picks from its ServerHello. Only Initial packets are used
// (RFC 9001 5: their keys come from the connection id), so no full QUIC stack is needed.
func ProbeHTTP3(addr string, opts Options) *HTTP3 {
	res := &HTTP3{Address: addr}
	g, err := quicHello(addr, opts)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Group = fmt.Sprintf("0x%04x", g)
	for _, gi := range Groups {
		if gi.ID == g {
			res.Group = gi.Name
			res.PQ = gi.Kind == KindPQ || gi.Kind == KindHybrid
		}
	}
	return res
}

func quicHello(addr string, opts Options) (g uint16, err error) {
	if opts.Timeout == 0 {
		opts.Timeout = defaultTimeout
	}
	d := &net.Dialer{}
	if opts.Dialer != nil {
		cp := *opts.Dialer
		d = &cp
	}
	d.Timeout = opts.Timeout
	if opts.ServerName == "" {
		if opts.ServerName, _, err = net.SplitHostPort(addr); err != nil {
			return 0, err
		}
	}
	conn, err := d.Dial("udp", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	dcid, scid := make([]byte, quicConnIDLen), make([]byte, quicConnIDLen)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)
	ch, err := quicClientHello(opts.ServerName, scid)
	if err != nil {
		return 0, err
	}
	var token []byte
	retried := false
	send := func() error {
		ck, err := quicInitialKeys(dcid, "client in")
		if err != nil {
			return err
		}
		for _, pkt := range quicInitialPackets(ck, dcid, scid, token, ch) {
			if _, err := conn.Write(pkt); err != nil {
				return err
			}
		}
		return nil
	}
	if err := send(); err != nil {
		return 0, err
	}
	sk, err := quicInitialKeys(dcid, "server in")
	if err != nil {
		return 0, err
	}
	var stream cryptoStream
	deadline := time.Now().Add(opts.Timeout)
	resent := false
	buf := make([]byte, quicMaxRead)
	for {
		//one resend halfway, in case a datagram was lost
		wait := deadline
		if !resent {
			wait = time.Now().Add(opts.Timeout / 3)
		}
		_ = conn.SetReadDeadline(wait)
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if !resent && time.Now().Before(deadline) {
					resent = true
					if err := send(); err != nil {
						return 0, err
					}
					continue
				}
				return 0, errors.New("no QUIC answer on UDP " + addr)
			}
			return 0, err
		}
		pk, err := openDatagram(buf[:n], sk)
		if err != nil {
			continue //not ours or damaged: wait for the next one
		}
		if pk.versionNeg {
			return 0, errors.New("server does not speak QUIC version 1")
		}
		if pk.retry != nil {
			if retried {
				continue
			}
			retried = true
			//a Retry gives a new connection id and a token; keys follow the new id (RFC 9000 8.1.2)
			dcid, token = pk.retry.scid, pk.retry.token
			if sk, err = quicInitialKeys(dcid, "server in"); err != nil {
				return 0, err
			}
			if err := send(); err != nil {
				return 0, err
			}
			continue
		}
		for _, p := range pk.payloads {
			if err := stream.frames(p); err != nil {
				return 0, err
			}
		}
		hs := stream.contiguous()
		if len(hs) < 4 {
			continue
		}
		if hs[0] != msgServerHello {
			return 0, fmt.Errorf("unexpected handshake message %d", hs[0])
		}
		msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if msgLen > maxServerHello {
			return 0, fmt.Errorf("ServerHello of %d bytes", msgLen)
		}
		if len(hs) < 4+msgLen {
			continue
		}
		rep, err := parseServerHello(hs[4 : 4+msgLen])
		if err != nil {
			return 0, err
		}
		if rep.version != VersionTLS13 || rep.group == 0 {
			return 0, errors.New("QUIC ServerHello without a TLS 1.3 key share")
		}
		return rep.group, nil
	}
}

// quicClientHello is the ClientHello Go's own QUIC client sends, with browser group preferences
func quicClientHello(serverName string, scid []byte) ([]byte, error) {
	cfg := browserConfig(serverName)
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"h3"}
	qc := tls.QUICClient(&tls.QUICConfig{TLSConfig: cfg})
	defer qc.Close()
	//initial_source_connection_id must match the packets' source id (RFC 9000 7.3); the rest are small sane limits
	var tp []byte
	for _, p := range []struct {
		id  uint64
		val []byte
	}{
		{0x0f, scid},
		{0x01, appendVarint(nil, 30000)}, // max_idle_timeout ms
		{0x04, appendVarint(nil, 1<<20)}, // initial_max_data
		{0x05, appendVarint(nil, 1<<18)}, // initial_max_stream_data_bidi_local
		{0x06, appendVarint(nil, 1<<18)}, // initial_max_stream_data_bidi_remote
		{0x07, appendVarint(nil, 1<<18)}, // initial_max_stream_data_uni
		{0x08, appendVarint(nil, 100)},   // initial_max_streams_bidi
		{0x09, appendVarint(nil, 100)},   // initial_max_streams_uni
	} {
		tp = appendVarint(tp, p.id)
		tp = appendVarint(tp, uint64(len(p.val)))
		tp = append(tp, p.val...)
	}
	qc.SetTransportParameters(tp)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := qc.Start(ctx); err != nil {
		return nil, err
	}
	var ch []byte
	for {
		e := qc.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			ch = append(ch, e.Data...)
		}
	}
	if len(ch) == 0 {
		return nil, errors.New("no ClientHello")
	}
	return ch, nil
}

type quicKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

// quicInitialKeys derives the Initial keys of one side ("client in" or "server in") from the destination connection id
func quicInitialKeys(dcid []byte, side string) (*quicKeys, error) {
	secret, err := sideSecret(dcid, side)
	if err != nil {
		return nil, err
	}
	key, err := expandLabel(secret, "quic key", 16)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := expandLabel(secret, "quic hp", 16)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return &quicKeys{aead: aead, iv: iv, hp: hp}, nil
}

// sideSecret is the Initial secret of one side (RFC 9001 5.2)
func sideSecret(dcid []byte, side string) ([]byte, error) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicInitialSalt)
	if err != nil {
		return nil, err
	}
	return expandLabel(initial, side, 32)
}

// expandLabel is HKDF-Expand-Label of TLS 1.3 with an empty context (RFC 8446 7.1)
func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(full))}
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}

func (k *quicKeys) nonce(pn uint64) []byte {
	n := slices.Clone(k.iv)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

func (k *quicKeys) mask(sample []byte) []byte {
	m := make([]byte, 16)
	k.hp.Encrypt(m, sample)
	return m
}

// quicInitialPackets splits the ClientHello over client Initial packets, one per datagram, each padded to the minimum size
func quicInitialPackets(k *quicKeys, dcid, scid, token, ch []byte) [][]byte {
	var out [][]byte
	off := 0
	for pn := uint64(0); off < len(ch); pn++ {
		var hdr []byte
		hdr = append(hdr, 0xc3) //long header, Initial, 4 byte packet number
		hdr = binary.BigEndian.AppendUint32(hdr, quicVersion1)
		hdr = append(hdr, byte(len(dcid)))
		hdr = append(hdr, dcid...)
		hdr = append(hdr, byte(len(scid)))
		hdr = append(hdr, scid...)
		hdr = appendVarint(hdr, uint64(len(token)))
		hdr = append(hdr, token...)
		//room for the 2 byte length, the packet number, a CRYPTO frame header (type, offset, length) and the tag
		room := quicMinDatagram - len(hdr) - 2 - 4 - (1 + 4 + 2) - k.aead.Overhead()
		chunk := min(room, len(ch)-off)
		var payload []byte
		payload = append(payload, 0x06)
		payload = appendVarint(payload, uint64(off))
		payload = appendVarint(payload, uint64(chunk))
		payload = append(payload, ch[off:off+chunk]...)
		off += chunk
		//PADDING frames are zero bytes
		for len(hdr)+2+4+len(payload)+k.aead.Overhead() < quicMinDatagram {
			payload = append(payload, 0)
		}
		length := 4 + len(payload) + k.aead.Overhead()
		hdr = append(hdr, 0x40|byte(length>>8), byte(length))
		pnOff := len(hdr)
		hdr = binary.BigEndian.AppendUint32(hdr, uint32(pn))
		pkt := k.aead.Seal(slices.Clone(hdr), k.nonce(pn), payload, hdr)
		m := k.mask(pkt[pnOff+4 : pnOff+4+16])
		pkt[0] ^= m[0] & 0x0f
		for i := 0; i < 4; i++ {
			pkt[pnOff+i] ^= m[1+i]
		}
		out = append(out, pkt)
	}
	return out
}

type quicRetry struct{ scid, token []byte }

// quicDatagram is what one server datagram held: decrypted Initial payloads, or a Retry, or version negotiation
type quicDatagram struct {
	payloads   [][]byte
	retry      *quicRetry
	versionNeg bool
}

var errQUICPacket = errors.New("malformed QUIC packet")

// openDatagram walks the coalesced long header packets of one datagram and decrypts the Initial ones
func openDatagram(b []byte, k *quicKeys) (quicDatagram, error) {
	var out quicDatagram
	for len(b) > 0 {
		if b[0]&0x80 == 0 {
			break //short header: 1-RTT, not readable here
		}
		if len(b) < 7 {
			return out, errQUICPacket
		}
		if binary.BigEndian.Uint32(b[1:5]) == 0 {
			out.versionNeg = true
			return out, nil
		}
		typ := (b[0] >> 4) & 3
		p := 5
		dl := int(b[p])
		p += 1 + dl
		if p >= len(b) {
			return out, errQUICPacket
		}
		sl := int(b[p])
		p++
		if p+sl > len(b) {
			return out, errQUICPacket
		}
		scid := b[p : p+sl]
		p += sl
		if typ == 3 {
			//Retry: token, then a 16 byte integrity tag
			if len(b)-16 < p {
				return out, errQUICPacket
			}
			out.retry = &quicRetry{scid: slices.Clone(scid), token: slices.Clone(b[p : len(b)-16])}
			return out, nil
		}
		if typ == 0 {
			tl, n, ok := readVarint(b[p:])
			if !ok || uint64(len(b)-p-n) < tl {
				return out, errQUICPacket
			}
			p += n + int(tl)
		}
		length, n, ok := readVarint(b[p:])
		if !ok || uint64(len(b)-p-n) < length {
			return out, errQUICPacket
		}
		p += n
		end := p + int(length)
		if typ == 0 {
			pl, err := openInitial(b[:end], p, k)
			if err != nil {
				return out, err
			}
			out.payloads = append(out.payloads, pl)
		}
		b = b[end:]
	}
	return out, nil
}

// openInitial removes header protection and decrypts one Initial packet whose packet number starts at pnOff
func openInitial(pkt []byte, pnOff int, k *quicKeys) ([]byte, error) {
	if len(pkt) < pnOff+4+16 {
		return nil, errQUICPacket
	}
	m := k.mask(pkt[pnOff+4 : pnOff+4+16])
	hdr := slices.Clone(pkt[:pnOff+4])
	hdr[0] ^= m[0] & 0x0f
	pnLen := int(hdr[0]&3) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOff+i] ^= m[1+i]
		pn = pn<<8 | uint64(hdr[pnOff+i])
	}
	hdr = hdr[:pnOff+pnLen]
	return k.aead.Open(nil, k.nonce(pn), pkt[pnOff+pnLen:], hdr)
}

// cryptoStream puts CRYPTO frame data back in order
type cryptoStream struct {
	parts map[uint64][]byte
}

func (s *cryptoStream) contiguous() []byte {
	var out []byte
	for {
		next, ok := s.parts[uint64(len(out))]
		if !ok {
			//a later frame may start inside what is already there
			found := false
			for off, d := range s.parts {
				if off < uint64(len(out)) && off+uint64(len(d)) > uint64(len(out)) {
					out = append(out, d[uint64(len(out))-off:]...)
					found = true
					break
				}
			}
			if !found {
				return out
			}
			continue
		}
		if len(next) == 0 {
			return out
		}
		out = append(out, next...)
		if len(out) > maxServerHello+4 {
			return out
		}
	}
}

// frames reads the frames of one decrypted Initial payload; a CONNECTION_CLOSE becomes an error
func (s *cryptoStream) frames(p []byte) error {
	if s.parts == nil {
		s.parts = map[uint64][]byte{}
	}
	for len(p) > 0 {
		typ, n, ok := readVarint(p)
		if !ok {
			return errQUICPacket
		}
		p = p[n:]
		switch typ {
		case 0x00, 0x01: //PADDING, PING
		case 0x02, 0x03: //ACK
			fields := 4
			var cnt uint64
			for i := 0; i < fields; i++ {
				v, n, ok := readVarint(p)
				if !ok {
					return errQUICPacket
				}
				if i == 2 {
					cnt = v
					if cnt > 256 {
						return errQUICPacket
					}
					fields += 2 * int(cnt)
				}
				p = p[n:]
			}
			if typ == 0x03 {
				for i := 0; i < 3; i++ {
					_, n, ok := readVarint(p)
					if !ok {
						return errQUICPacket
					}
					p = p[n:]
				}
			}
		case 0x06: //CRYPTO
			off, n, ok := readVarint(p)
			if !ok {
				return errQUICPacket
			}
			p = p[n:]
			l, n, ok := readVarint(p)
			if !ok || uint64(len(p)-n) < l || off+l > maxServerHello+4 {
				return errQUICPacket
			}
			p = p[n:]
			s.parts[off] = slices.Clone(p[:l])
			p = p[l:]
		case 0x1c, 0x1d: //CONNECTION_CLOSE
			code, n, ok := readVarint(p)
			if !ok {
				return errQUICPacket
			}
			p = p[n:]
			if typ == 0x1c {
				if _, n, ok = readVarint(p); !ok {
					return errQUICPacket
				}
				p = p[n:]
			}
			rl, n, ok := readVarint(p)
			reason := ""
			if ok && uint64(len(p)-n) >= rl {
				reason = string(bytes.ToValidUTF8(p[n:n+int(rl)], nil))
			}
			msg := fmt.Sprintf("server closed the QUIC connection (error 0x%x", code)
			if code >= 0x100 && code < 0x200 {
				msg += fmt.Sprintf(", TLS alert %d", code-0x100)
			}
			if reason != "" {
				msg += ": " + reason
			}
			return errors.New(msg + ")")
		default:
			return fmt.Errorf("unexpected QUIC frame 0x%x in an Initial packet", typ)
		}
	}
	return nil
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, 0x40|byte(v>>8), byte(v))
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, 0x80000000|uint32(v))
	default:
		return binary.BigEndian.AppendUint64(b, 0xc000000000000000|v)
	}
}

func readVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, true
}
