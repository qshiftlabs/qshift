package sops

import (
	"io"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"
)

func encrypt(w io.Writer, to []*openpgp.Entity, classic, pq string) {
	pt, _ := openpgp.Encrypt(w, to, nil, nil, nil)
	_ = pt
	r1, _ := age.ParseX25519Recipient(classic)
	r2, _ := age.ParseHybridRecipient(pq)
	_, _ = r1, r2
}
