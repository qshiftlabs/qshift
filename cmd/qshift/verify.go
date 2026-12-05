package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/attest"
)

const maxStatementBytes = 1 << 20

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "trust this public key file instead of the QShift Labs keys built in")
	offline := fs.Bool("offline", false, "skip the check whether the owner cancelled the statement (needs no network)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: qshift verify FILE|URL [--key file] [--offline]\n\nChecks a signed readiness statement (statement.json from a verify page, or its URL),\nor the checksums.txt.sig of a qshift release and the downloads next to it.")
		fs.PrintDefaults()
	}
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if len(pos) != 1 {
		fs.Usage()
		return exitError
	}
	keys := attest.EmbeddedKeys()
	if *keyPath != "" {
		text, err := os.ReadFile(*keyPath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		k, err := attest.ParseKey(string(text))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		keys = []attest.Key{k}
	}
	data, err := readStatement(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if attest.PayloadTypeOf(data) == attest.ChecksumsPayloadType {
		return verifyRelease(pos[0], data, keys, stdout)
	}
	st, keyID, err := attest.Verify(data, keys)
	if err != nil {
		fmt.Fprintf(stdout, "NOT VALID: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "Signature valid: ML-DSA-87, key %s\n\n", keyID)
	fmt.Fprintf(stdout, "  repository  %s (workspace %s)\n", st.Subject.Repo, st.Subject.Workspace)
	if st.Subject.Commit != "" {
		fmt.Fprintf(stdout, "  commit      %s %s\n", st.Subject.Commit, st.Subject.Branch)
	}
	fmt.Fprintf(stdout, "  made        %s\n", attest.AssuranceText(st.Assurance))
	if st.Subject.Source != "" {
		fmt.Fprintf(stdout, "  source      %s\n", st.Subject.Source)
	}
	if st.Subject.Run != "" {
		fmt.Fprintf(stdout, "  github run  %s\n", st.Subject.Run)
	}
	fmt.Fprintf(stdout, "  grade       %s (profile %s)\n", st.Result.Grade, st.Scan.Profile)
	fmt.Fprintf(stdout, "  findings    %d quantum-vulnerable, %d weak today, %d below profile, %d ready, %d waiting on others, %d accepted\n", st.Result.Critical, st.Result.High, st.Result.Medium, st.Result.OK, st.Result.Waiting, st.Result.Suppressed)
	fmt.Fprintf(stdout, "  scanned     %s with qshift %s, %d files\n", st.Scan.ScannedAt.Format("2006-01-02 15:04 MST"), st.Scan.ToolVersion, st.Scan.Files)
	fmt.Fprintf(stdout, "  valid until %s\n", st.ExpiresAt.Format("2006-01-02"))
	if st.VerifyURL != "" {
		fmt.Fprintf(stdout, "  verify page %s\n", st.VerifyURL)
	}
	if *offline {
		fmt.Fprintln(stdout, "\nNot checked whether the owner cancelled it (--offline).")
	} else {
		cancelled, err := checkRevoked(st, keys)
		if err != nil {
			fmt.Fprintf(stdout, "\nCOULD NOT CHECK whether the owner cancelled it: %v\nRun with --offline to skip this check.\n", err)
			return exitError
		}
		if cancelled != nil {
			fmt.Fprintf(stdout, "\nCANCELLED by the owner on %s: do not rely on this statement.\n", cancelled.RevokedAt.Format("2006-01-02"))
			return exitError
		}
	}
	if time.Now().After(st.ExpiresAt) {
		fmt.Fprintf(stdout, "\nEXPIRED on %s: the signature is real, but the statement is out of date. Ask for a current one.\n", st.ExpiresAt.Format("2006-01-02"))
		return exitFindings
	}
	fmt.Fprintln(stdout, "\nThe verify page shows whether a newer scan of this repository exists.")
	return exitOK
}

// verifyRelease checks a signed checksums.txt and every listed download found next to the signature file
func verifyRelease(sigPath string, data []byte, keys []attest.Key, stdout io.Writer) int {
	sums, keyID, err := attest.VerifyChecksums(data, keys)
	if err != nil {
		fmt.Fprintf(stdout, "NOT VALID: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "Release signature valid: ML-DSA-87, key %s\n", keyID)
	release := ""
	for _, line := range strings.Split(string(sums), "\n") {
		if _, name, ok := strings.Cut(strings.TrimSpace(line), "  "); ok {
			if m := releaseName.FindStringSubmatch(name); m != nil {
				release = m[1]
			}
		}
	}
	if release == "" {
		fmt.Fprintln(stdout, "The signed checksums name no release version (releases before v0.2.0 do not).")
	} else {
		fmt.Fprintf(stdout, "Release %s\n", release)
		if NewerVersion(version, release) {
			fmt.Fprintf(stdout, "WARNING: this release is older than the qshift you run (%s): make sure you meant to download an old one.\n", version)
		}
	}
	fmt.Fprintln(stdout)
	remote := strings.HasPrefix(sigPath, "https://") || strings.HasPrefix(sigPath, "http://")
	dir := filepath.Dir(sigPath)
	checked, bad := 0, 0
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		want, name, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !ok || name != filepath.Base(name) {
			continue
		}
		f, err := os.Open(filepath.Join(dir, name))
		if remote || err != nil {
			if releaseName.MatchString(name) {
				continue
			}
			fmt.Fprintf(stdout, "  %-32s not here\n", name)
			continue
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		checked++
		if err != nil || hex.EncodeToString(h.Sum(nil)) != want {
			bad++
			fmt.Fprintf(stdout, "  %-32s DOES NOT MATCH\n", name)
			continue
		}
		fmt.Fprintf(stdout, "  %-32s ok\n", name)
	}
	switch {
	case bad > 0:
		fmt.Fprintf(stdout, "\n%d of %d downloads DO NOT MATCH the signed checksums: do not run them.\n", bad, checked)
		return exitError
	case checked == 0:
		fmt.Fprintln(stdout, "\nNothing checked: no download found next to the signature. Put the archive in the same folder as checksums.txt.sig.")
		return exitFindings
	case checked == 1:
		fmt.Fprintln(stdout, "\n1 download matches the signed checksums.")
	default:
		fmt.Fprintf(stdout, "\n%d downloads match the signed checksums.\n", checked)
	}
	return exitOK
}

// scripts/release.sh lists qshift_vX.Y.Z.txt in checksums.txt, so the signed list names its release
var releaseName = regexp.MustCompile(`^qshift_(v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)\.txt$`)

// NewerVersion tells whether running (0.2.0, no v) is a later release than other (v0.1.0); dev builds never are
func NewerVersion(running, other string) bool {
	a, okA := ParseVersion(running)
	b, okB := ParseVersion(other)
	if !okA || !okB {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func ParseVersion(v string) ([3]int, bool) {
	var out [3]int
	v, _, _ = strings.Cut(strings.TrimPrefix(v, "v"), "-")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// checkRevoked reads the issuer's signed cancellation list, from the site named in the signed verify URL
func checkRevoked(st *attest.Statement, keys []attest.Key) (*attest.Revoked, error) {
	u, err := url.Parse(st.VerifyURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("the statement names no website to ask")
	}
	data, err := readStatement(u.Scheme + "://" + u.Host + attest.RevocationsPath)
	if err != nil {
		return nil, err
	}
	list, err := attest.VerifyRevocations(data, keys, time.Now())
	if err != nil {
		return nil, err
	}
	return list.Find(st.Scan.ID), nil
}

func readStatement(src string) ([]byte, error) {
	if strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://") {
		client := &http.Client{Timeout: 20 * time.Second}
		resp, err := client.Get(src)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s answered HTTP %d", src, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, maxStatementBytes))
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxStatementBytes))
}
