package geth

import "github.com/ethereum/go-ethereum/crypto"

func sign(h []byte) {
	key, _ := crypto.GenerateKey()
	sig, _ := crypto.Sign(h, key)
	_ = crypto.Keccak256(sig)
}
