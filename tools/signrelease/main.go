// signrelease signs a release's checksums.txt: reads the base64 seed from stdin, writes checksums.txt.sig next to it
package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/qshiftlabs/qshift/internal/attest"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: signrelease dist/checksums.txt < seed")
		os.Exit(2)
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil || len(seed) != 32 {
		fmt.Fprintln(os.Stderr, "stdin must be the base64 32-byte seed")
		os.Exit(2)
	}
	sums, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	env, err := attest.SignChecksums(seed, sums)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := os.WriteFile(os.Args[1]+".sig", append(env, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Println("signed", os.Args[1]+".sig")
}
