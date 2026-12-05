// keygen makes an ML-DSA-87 statement signing key: the 32-byte seed (a website secret) and the public key file
package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/qshiftlabs/qshift/internal/attest"
)

func main() {
	seedOut := flag.String("seed-out", "", "file for the base64 seed (keep it secret); must not exist yet")
	pubOut := flag.String("pub-out", "", "file for the public key; must not exist yet")
	label := flag.String("label", "QShift Labs statement signing key", "comment line in the public key file")
	flag.Parse()
	if *seedOut == "" || *pubOut == "" {
		fmt.Fprintln(os.Stderr, "usage: keygen -seed-out FILE -pub-out FILE")
		os.Exit(2)
	}
	//never overwrite a key in use: check both first, so a half-made pair is not left behind
	for _, p := range []string{*seedOut, *pubOut} {
		if _, err := os.Lstat(p); err == nil {
			fmt.Fprintf(os.Stderr, "%s already exists, not overwriting it\n", p)
			os.Exit(1)
		}
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		panic(err)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		panic(err)
	}
	pub := sk.PublicKey().Bytes()
	if err := WriteNew(*seedOut, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	text := fmt.Sprintf("# %s\n# ML-DSA-87 (FIPS 204), key id %s, made %s\n%s\n", *label, attest.KeyID(pub), time.Now().UTC().Format("2006-01-02"), base64.StdEncoding.EncodeToString(pub))
	if err := WriteNew(*pubOut, []byte(text), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("key id", attest.KeyID(pub))
}

// WriteNew writes a file that must not exist yet (O_EXCL), so a production seed is never replaced
func WriteNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
