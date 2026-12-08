package chains

import (
	"github.com/OffchainLabs/prysm/v7/crypto/bls"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/libp2p/go-libp2p/core/crypto"
)

func keys() {
	sk, _ := bls.RandKey()
	_ = bls.AggregateSignatures(nil)
	priv, _, _ := crypto.GenerateSecp256k1Key(nil)
	_ = sk
	_ = priv
	_ = gethcrypto.Keccak256(nil)
}
