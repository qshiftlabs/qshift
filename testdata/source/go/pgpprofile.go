package pgpprofile

import (
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func configs(cfg *packet.Config) []*packet.Config {
	cfg.Algorithm = packet.PubKeyAlgoEdDSA
	rsa := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 4096}
	low := &packet.Config{Algorithm: packet.PubKeyAlgoMldsa65Ed25519}
	high := &packet.Config{Algorithm: packet.PubKeyAlgoMldsa87Ed448}
	_, _ = openpgp.NewEntity("a", "", "a@example.com", cfg)
	return []*packet.Config{rsa, low, high}
}
