// Package jose reads JSON Web Keys (RFC 7517) for grading: type, curve or size, and whether private parts are present.
package jose

import (
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

// Key is one JSON Web Key, without its key material
type Key struct {
	Kid     string `json:"kid,omitempty"`
	Kty     string `json:"kty"`
	Alg     string `json:"alg,omitempty"`
	Crv     string `json:"crv,omitempty"`
	Bits    int    `json:"bits,omitempty"`
	Private bool   `json:"private,omitempty"`
}

// private and secret parts a public key must never carry
var privateFields = []string{"d", "p", "q", "dp", "dq", "qi", "k", "priv"}

// ReadKeys reads at most max keys of a parsed JWKS "keys" list (or single JWK objects); entries without kty are skipped
func ReadKeys(raw []map[string]any, max int) []Key {
	var out []Key
	for _, m := range raw {
		if len(out) == max {
			break
		}
		s := func(k string) string { v, _ := m[k].(string); return v }
		k := Key{Kid: s("kid"), Kty: s("kty"), Alg: s("alg"), Crv: s("crv")}
		if k.Kty == "" {
			continue
		}
		for _, f := range privateFields {
			if _, ok := m[f]; ok {
				k.Private = true
			}
		}
		if k.Kty == "oct" {
			k.Private = true
		}
		if k.Kty == "RSA" {
			if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s("n"), "=")); err == nil {
				k.Bits = new(big.Int).SetBytes(b).BitLen()
			}
		}
		out = append(out, k)
	}
	return out
}

// Name is a short label of a key: RSA-2048, P-256, Ed25519, ML-DSA-65
func (k Key) Name() string {
	switch {
	case k.Kty == "RSA" && k.Bits > 0:
		return fmt.Sprintf("RSA-%d", k.Bits)
	case k.Kty == "EC" || k.Kty == "OKP":
		if k.Crv != "" {
			return k.Crv
		}
	case k.Kty == "AKP" || strings.HasPrefix(k.Alg, "ML-DSA"):
		if k.Alg != "" {
			return k.Alg
		}
	}
	return k.Kty
}

// PostQuantum reports an ML-DSA or SLH-DSA key (kty AKP)
func (k Key) PostQuantum() bool {
	return k.Kty == "AKP" || strings.HasPrefix(k.Alg, "ML-DSA") || strings.HasPrefix(k.Alg, "SLH-DSA")
}

// Algorithm names the key as certs.KeyAlgorithm names a parsed key ("RSA", "ECDSA P-256", "Ed25519", "ML-DSA-65"),
// with its size in bits where the name does not say it; "" for a shared secret (oct) or a type it does not know
func (k Key) Algorithm() (string, int) {
	switch k.Kty {
	case "RSA":
		return "RSA", k.Bits
	case "EC":
		bits := map[string]int{"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256}[k.Crv]
		return "ECDSA " + k.Crv, bits
	case "OKP":
		return k.Crv, 0
	case "AKP":
		if strings.HasPrefix(k.Alg, "SLH-DSA") {
			return "SLH-DSA", 0
		}
		return k.Alg, 0
	}
	return "", 0
}
