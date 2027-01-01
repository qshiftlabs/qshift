// Package tlsprobe asks a live TLS server which protocol versions and key exchange groups it accepts.
//
// Support is tested with hand-built ClientHello messages: a TLS 1.3 hello that offers one group and
// no key share makes a server that supports the group answer with a HelloRetryRequest naming it,
// so no key generation is needed and every group, including pure ML-KEM, can be tested.
package tlsprobe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// TLS protocol versions.
const (
	VersionSSL30 uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

const (
	recordHandshake = 0x16
	recordAlert     = 0x15
	msgClientHello  = 1
	msgServerHello  = 2

	extServerName        = 0x0000
	extSupportedGroups   = 0x000a
	extECPointFormats    = 0x000b
	extSignatureAlgs     = 0x000d
	extSupportedVersions = 0x002b
	extPSKModes          = 0x002d
	extKeyShare          = 0x0033
	extPadding           = 0x0015
	extRenegotiationInfo = 0xff01

	maxRecord = 1 << 14
	// maxServerHello bounds what a server may claim; a real one is a few KB even with an ML-KEM-1024 share
	maxServerHello = 64 << 10
)

// helloRetryRandom marks a ServerHello that is a HelloRetryRequest (RFC 8446 4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// Cipher suites offered in TLS 1.0 to 1.2 hellos: modern ones plus the weak ones a server might still pick.
var legacySuites = []uint16{
	0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE AEAD
	0xc009, 0xc013, 0xc00a, 0xc014, // ECDHE CBC
	0xc023, 0xc024, 0xc027, 0xc028, 0x0067, 0x006b, 0x003c, 0x003d, // CBC with SHA-256 or SHA-384
	0x009c, 0x009d, 0x002f, 0x0035, // RSA key transport
	0x009e, 0x009f, 0x0033, 0x0039, // DHE
	0xc012, 0x000a, // 3DES
	0xc011, 0x0005, 0x0004, // RC4
}

// RSA key transport suites only: a server that answers a hello with just these still allows them.
var rsaKexSuites = []uint16{0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d}

var tls13Suites = []uint16{0x1301, 0x1302, 0x1303}

// suiteAES256 is TLS_AES_256_GCM_SHA384
const suiteAES256 = 0x1302

// Cipher suites broken today: RC4, 3DES, single DES, export and NULL (no encryption).
var weakSuites = map[uint16]string{
	0x0004: "RC4", 0x0005: "RC4", 0xc007: "RC4", 0xc011: "RC4",
	0x000a: "3DES", 0x0016: "3DES", 0xc008: "3DES", 0xc012: "3DES",
	0x0009: "DES", 0x0015: "DES",
	0x0003: "export", 0x0006: "export", 0x0008: "export", 0x0014: "export",
	0x0001: "NULL", 0x0002: "NULL", 0x003b: "NULL", 0xc006: "NULL", 0xc010: "NULL",
}

// weakSuiteList is weakSuites in a fixed order, to offer in a ClientHello
var weakSuiteList = []uint16{0xc011, 0x0005, 0x0004, 0xc007, 0xc012, 0x000a, 0x0016, 0xc008, 0x0009, 0x0015, 0x0003, 0x0006, 0x0008, 0x0014, 0x0001, 0x0002, 0x003b, 0xc006, 0xc010}

// Signature schemes offered: classic plus ML-DSA, so a server with an ML-DSA certificate can answer.
var sigSchemes = []uint16{
	0x0904, 0x0905, 0x0906, // ML-DSA-44/65/87
	0x0403, 0x0503, 0x0603, // ECDSA
	0x0807, 0x0808, // Ed25519, Ed448
	0x0804, 0x0805, 0x0806, // RSA-PSS
	0x0401, 0x0501, 0x0601, // RSA PKCS#1
	0x0203, 0x0201, // SHA-1 based, last
}

var classicGroups = []uint16{0x001d, 0x0017, 0x0018, 0x0019}

type hello struct {
	host    string
	version uint16   // legacy_version field
	tls13   bool     // add supported_versions with TLS 1.3 only and an empty key_share
	groups  []uint16 // supported_groups
	suites  []uint16
	padTo   int // pad the record to this many bytes with the padding extension (RFC 7685)
}

func (h hello) marshal() []byte {
	var body bytes.Buffer
	ver := h.version
	if h.tls13 {
		ver = VersionTLS12
	}
	put16(&body, ver)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body.Write(rnd)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body.WriteByte(32)
	body.Write(sid)
	put16(&body, uint16(2*len(h.suites)))
	for _, s := range h.suites {
		put16(&body, s)
	}
	body.Write([]byte{1, 0}) // null compression only

	var ext bytes.Buffer
	//SNI is a name without the trailing dot (RFC 6066 3)
	host := strings.TrimSuffix(h.host, ".")
	if host != "" && net.ParseIP(host) == nil {
		name := []byte(host)
		addExt(&ext, extServerName, func(b *bytes.Buffer) {
			put16(b, uint16(len(name)+3))
			b.WriteByte(0)
			put16(b, uint16(len(name)))
			b.Write(name)
		})
	}
	addExt(&ext, extSupportedGroups, func(b *bytes.Buffer) {
		put16(b, uint16(2*len(h.groups)))
		for _, g := range h.groups {
			put16(b, g)
		}
	})
	addExt(&ext, extECPointFormats, func(b *bytes.Buffer) { b.Write([]byte{1, 0}) })
	addExt(&ext, extSignatureAlgs, func(b *bytes.Buffer) {
		put16(b, uint16(2*len(sigSchemes)))
		for _, s := range sigSchemes {
			put16(b, s)
		}
	})
	addExt(&ext, extRenegotiationInfo, func(b *bytes.Buffer) { b.WriteByte(0) })
	if h.tls13 {
		addExt(&ext, extSupportedVersions, func(b *bytes.Buffer) { b.Write([]byte{2, 0x03, 0x04}) })
		addExt(&ext, extPSKModes, func(b *bytes.Buffer) { b.Write([]byte{1, 1}) })
		addExt(&ext, extKeyShare, func(b *bytes.Buffer) { put16(b, 0) })
	}
	//record header 5, handshake header 4, extensions length 2, padding extension header 4
	if fill := h.padTo - (5 + 4 + body.Len() + 2 + ext.Len() + 4); fill >= 0 {
		addExt(&ext, extPadding, func(b *bytes.Buffer) { b.Write(make([]byte, fill)) })
	}
	put16(&body, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(msgClientHello)
	hs.Write([]byte{byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())})
	hs.Write(body.Bytes())

	recVer := VersionTLS10
	if h.version == VersionSSL30 {
		recVer = VersionSSL30
	}
	var rec bytes.Buffer
	rec.WriteByte(recordHandshake)
	put16(&rec, recVer)
	put16(&rec, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func put16(b *bytes.Buffer, v uint16) { b.Write([]byte{byte(v >> 8), byte(v)}) }

func addExt(b *bytes.Buffer, typ uint16, fill func(*bytes.Buffer)) {
	var data bytes.Buffer
	fill(&data)
	put16(b, typ)
	put16(b, uint16(data.Len()))
	b.Write(data.Bytes())
}

// reply is what the server answered to one hello.
type reply struct {
	alert       bool
	alertDesc   byte
	version     uint16 // negotiated version (supported_versions wins over the legacy field)
	retry       bool   // HelloRetryRequest
	group       uint16 // key_share group of a HelloRetryRequest or ServerHello
	cipherSuite uint16
}

var errNoAnswer = errors.New("server closed the connection without an answer")

// exchange sends one hello and reads the first handshake message or alert.
func exchange(opts Options, addr string, h hello) (reply, error) {
	timeout := opts.Dialer.Timeout
	conn, err := dial(opts, addr)
	if err != nil {
		return reply{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(h.marshal()); err != nil {
		return reply{}, err
	}
	return readReply(conn)
}

const (
	alertWarning          = 1
	alertUnrecognizedName = 112
)

func readReply(r io.Reader) (reply, error) {
	var hs []byte
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(r, hdr); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return reply{}, errNoAnswer
			}
			return reply{}, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n > maxRecord+2048 {
			return reply{}, fmt.Errorf("record too long (%d bytes): not a TLS server?", n)
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return reply{}, err
		}
		switch hdr[0] {
		case recordAlert:
			if len(data) < 2 {
				return reply{}, errors.New("short alert")
			}
			//a warning that the name is unknown: the handshake goes on
			if data[0] == alertWarning && data[1] == alertUnrecognizedName {
				continue
			}
			return reply{alert: true, alertDesc: data[1]}, nil
		case recordHandshake:
			hs = append(hs, data...)
			body, err := serverHelloBody(hs)
			var big helloSizeError
			if errors.As(err, &big) {
				return reply{}, fmt.Errorf("%w: not a TLS server?", err)
			}
			if err != nil {
				return reply{}, err
			}
			if body == nil {
				continue
			}
			return parseServerHello(body)
		default:
			return reply{}, fmt.Errorf("unexpected record type %d: not a TLS server?", hdr[0])
		}
	}
}

type helloSizeError int

func (e helloSizeError) Error() string { return fmt.Sprintf("ServerHello of %d bytes", int(e)) }

// serverHelloBody is the ServerHello message once hs holds all of it, nil while more bytes are needed
func serverHelloBody(hs []byte) ([]byte, error) {
	if len(hs) < 4 {
		return nil, nil
	}
	if hs[0] != msgServerHello {
		return nil, fmt.Errorf("unexpected handshake message %d", hs[0])
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if msgLen > maxServerHello {
		return nil, helloSizeError(msgLen)
	}
	if len(hs) < 4+msgLen {
		return nil, nil
	}
	return hs[4 : 4+msgLen], nil
}

func parseServerHello(b []byte) (reply, error) {
	bad := errors.New("malformed ServerHello")
	if len(b) < 2+32+1 {
		return reply{}, bad
	}
	rep := reply{version: binary.BigEndian.Uint16(b[0:2])}
	rep.retry = bytes.Equal(b[2:34], helloRetryRandom)
	p := 34
	sidLen := int(b[p])
	p += 1 + sidLen
	if len(b) < p+3 {
		return reply{}, bad
	}
	rep.cipherSuite = binary.BigEndian.Uint16(b[p : p+2])
	p += 3
	if len(b) < p+2 {
		return rep, nil // no extensions: TLS 1.2 or older
	}
	extEnd := p + 2 + int(binary.BigEndian.Uint16(b[p:p+2]))
	p += 2
	if extEnd > len(b) {
		return reply{}, bad
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(b[p : p+2])
		l := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if p+l > extEnd {
			return reply{}, bad
		}
		d := b[p : p+l]
		switch typ {
		case extSupportedVersions:
			if l == 2 {
				rep.version = binary.BigEndian.Uint16(d)
			}
		case extKeyShare:
			if l >= 2 {
				rep.group = binary.BigEndian.Uint16(d[0:2])
			}
		}
		p += l
	}
	return rep, nil
}
