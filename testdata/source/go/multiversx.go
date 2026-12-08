package mx

import (
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
)

func keys() {
	blockKeyGen := signing.NewKeyGenerator(mcl.NewSuiteBLS12())
	txKeyGen := signing.NewKeyGenerator(ed25519.NewEd25519())
	signer := &singlesig.Ed25519Signer{}
	_, _, _ = blockKeyGen, txKeyGen, signer
}
