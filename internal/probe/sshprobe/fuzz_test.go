package sshprobe

import (
	"bytes"
	"testing"
)

// a hostile server picks every byte of the KEXINIT: parsing must never panic and lists must come from the input
func FuzzParseKexInit(f *testing.F) {
	pkt := kexInit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-ctr", "hmac-sha2-512", "hmac-sha1")
	f.Add(pkt[5:])
	f.Add([]byte{msgKexInit})
	f.Add(append([]byte{msgKexInit}, make([]byte, 20)...))
	f.Add(append(append([]byte{msgKexInit}, make([]byte, 16)...), 0xff, 0xff, 0xff, 0xff))
	f.Fuzz(func(t *testing.T, p []byte) {
		r, err := parseKexInit(p)
		if err != nil {
			return
		}
		total := 0
		for _, l := range [][]string{r.Kex, r.HostKeys, r.Ciphers, r.MACs} {
			for _, s := range l {
				total += len(s)
			}
		}
		if total > len(p) {
			t.Fatalf("lists hold %d bytes from a %d byte packet", total, len(p))
		}
		r.Findings()
	})
}

func FuzzReadPacket(f *testing.F) {
	f.Add(kexInit("curve25519-sha256", "ssh-ed25519"))
	f.Add([]byte{0, 0, 0, 1, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 4})
	f.Add([]byte{0, 0, 0, 8, 8, 1, 2, 3, 4, 5, 6, 7})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := readPacket(bytes.NewReader(b))
		if err == nil && len(p) > maxPacket {
			t.Fatalf("packet of %d bytes passed the cap", len(p))
		}
	})
}
