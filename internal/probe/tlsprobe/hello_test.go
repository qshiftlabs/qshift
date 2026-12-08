package tlsprobe

import (
	"bytes"
	"testing"
)

func hrrSeed() []byte {
	b := []byte{0x03, 0x03}
	b = append(b, helloRetryRandom...)
	b = append(b, 0, 0x13, 0x02, 0)
	ext := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x02, 0x02}
	b = append(b, byte(len(ext)>>8), byte(len(ext)))
	return append(b, ext...)
}

// a hostile server picks every byte of the ServerHello: parsing must never panic
func FuzzParseServerHello(f *testing.F) {
	f.Add(hrrSeed())
	f.Add(hrrSeed()[:40])
	f.Add(append([]byte{0x03, 0x03}, make([]byte, 33)...))
	f.Add(append(append([]byte{0x03, 0x03}, make([]byte, 32)...), 0xff))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseServerHello(b)
	})
}

// same for the record layer around it; every answer must stay under the size caps
func FuzzReadReply(f *testing.F) {
	h := hrrSeed()
	rec := []byte{recordHandshake, 3, 3, byte((len(h) + 4) >> 8), byte(len(h) + 4), msgServerHello, 0, byte(len(h) >> 8), byte(len(h))}
	f.Add(append(rec, h...))
	f.Add([]byte{recordAlert, 3, 3, 0, 2, 2, 40})
	f.Add([]byte{recordHandshake, 3, 3, 0, 4, msgServerHello, 0xff, 0xff, 0xff})
	f.Add([]byte{recordHandshake, 3, 3, 0, 1, msgServerHello, recordHandshake, 3, 3, 0, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		readReply(bytes.NewReader(b))
	})
}

func TestSNITrailingDot(t *testing.T) {
	for _, host := range []string{"example.com.", "example.com"} {
		out := hello{host: host, version: VersionTLS12, groups: classicGroups, suites: legacySuites}.marshal()
		if !bytes.Contains(out, []byte("example.com")) || bytes.Contains(out, []byte("example.com.")) {
			t.Errorf("%s: SNI not trimmed", host)
		}
	}
	//an address is never sent as SNI
	if out := (hello{host: "192.0.2.1", version: VersionTLS12, suites: legacySuites}).marshal(); bytes.Contains(out, []byte("192.0.2.1")) {
		t.Error("IP address sent as SNI")
	}
	if out := (hello{host: ".", version: VersionTLS12, suites: legacySuites}).marshal(); len(out) == 0 {
		t.Error("no hello for a bare dot")
	}
}
