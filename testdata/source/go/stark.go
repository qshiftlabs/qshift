package stark

import (
	"crypto/rand"

	"github.com/consensys/gnark-crypto/ecc/stark-curve/ecdsa"
)

func keys(msg []byte) {
	privKey, _ := ecdsa.GenerateKey(rand.Reader)
	sig, _ := privKey.Sign(msg, nil)
	ok, _ := privKey.PublicKey.Verify(sig, msg, nil)
	_ = ok
}
