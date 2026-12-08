package cosmos

import (
	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
)

func keys(algos keyring.SigningAlgoList, msg, sig []byte) bool {
	priv := secp256k1.GenPrivKey()
	algo, _ := keyring.NewSigningAlgoFromString(string(hd.Secp256k1Type), algos)
	_ = algo
	return priv.PubKey().VerifySignature(msg, sig)
}
