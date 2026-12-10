package keyfiles

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"time"

	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/model"
)

const (
	jksMagic   = 0xFEEDFEED
	jceksMagic = 0xCECECECE
	//JKS keeps at most this many entries in practice; a bigger count is not a keystore
	maxJKSEntries = 10000
)

// jksCerts reads the certificates of a JKS or JCEKS keystore: trusted certificate entries and the chains
// of private key entries are stored in the clear, only the private keys are encrypted. keys counts the
// private key entries.
func jksCerts(b []byte) (list []*x509.Certificate, keys int, err error) {
	r := jksReader{b: b}
	magic := r.u32()
	if magic != jksMagic && magic != jceksMagic {
		return nil, 0, errors.New("not a keystore")
	}
	version := r.u32()
	n := r.u32()
	if r.err != nil || (version != 1 && version != 2) || n > maxJKSEntries {
		return nil, 0, errors.New("not a keystore")
	}
	cert := func() {
		if version == 2 {
			r.utf()
		}
		der := r.bytes()
		if r.err != nil {
			return
		}
		if c, err := x509.ParseCertificate(der); err == nil {
			list = append(list, c)
		}
	}
	for i := uint32(0); i < n && r.err == nil; i++ {
		tag := r.u32()
		r.utf()
		r.skip(8)
		switch tag {
		case 1:
			keys++
			r.bytes()
			chain := r.u32()
			for j := uint32(0); j < chain && j < maxJKSEntries && r.err == nil; j++ {
				cert()
			}
		case 2:
			cert()
		default:
			//a JCEKS secret key entry is a serialized Java object: stop reading, keep what was read
			return list, keys, nil
		}
	}
	return list, keys, r.err
}

type jksReader struct {
	b   []byte
	err error
}

func (r *jksReader) skip(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errors.New("short")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *jksReader) u32() uint32 {
	b := r.skip(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *jksReader) utf() string {
	b := r.skip(2)
	if b == nil {
		return ""
	}
	return string(r.skip(int(binary.BigEndian.Uint16(b))))
}

func (r *jksReader) bytes() []byte {
	return r.skip(int(r.u32()))
}

// jksFindings grades the readable certificates of a Java keystore; false when it could not be read
func jksFindings(loc model.Location, content []byte, now time.Time) ([]model.Finding, int, bool) {
	list, keys, err := jksCerts(content)
	if err != nil && len(list) == 0 {
		return nil, 0, false
	}
	var out []model.Finding
	for _, c := range list {
		out = append(out, certs.Findings(c, loc, "keystore certificate", now)...)
	}
	return out, keys, true
}
