//go:debug tlsmlkem=0

package demo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func run() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sum := md5.Sum([]byte("x"))
	cfg := &tls.Config{MinVersion: tls.VersionTLS11, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
	ok := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	dk, _ := mlkem.GenerateKey1024()
	_, _, _, _, _, _ = key, ec, sum, cfg, ok, dk
}
