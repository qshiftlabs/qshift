package main

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/scan/deps"
)

// what each level means for the grade
var levelMeaning = map[model.Level]string{
	model.LevelCritical: "quantum-vulnerable: safe today, broken by a future quantum computer; keeps the grade at C or lower",
	model.LevelHigh:     "weak today: can be attacked now, without a quantum computer; keeps the grade at D or lower",
	model.LevelMedium:   "below the profile: post-quantum or fine today, but weaker than CNSA 2.0 asks",
	model.LevelInfo:     "a note: no effect on the grade",
	model.LevelOK:       "ready: what the profile asks for",
}

// builtin are the rules written in code (live servers, certificates, key files, go.mod), not in rules/*.yaml.
var builtin = map[string]struct {
	level     model.Level
	what, fix string
	seeAlso   string
}{
	"tls-no-pq-kex":              {model.LevelCritical, "The server's TLS key exchange is classic only (X25519, P-256...). Traffic recorded today can be decrypted once a large quantum computer exists.", "Offer X25519MLKEM768: it is on by default in OpenSSL 3.5+, BoringSSL and Go 1.24+, unless the configuration sets its own group list. For CNSA 2.0 also offer SecP384r1MLKEM1024 or MLKEM1024.", "nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"},
	"tls-pq-not-preferred":       {model.LevelCritical, "The server accepts a post-quantum group but picks a classic one when a client offers both, as every current browser does. So visitors still get classic key exchange.", "Put the post-quantum group first in the server's group list, or remove the list so the library's default order applies.", "nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;  OpenSSL: Groups = X25519MLKEM768:X25519"},
	"tls-http3-classic":          {model.LevelCritical, "The site advertises HTTP/3 (an Alt-Svc h3 header) and its QUIC listener picks a classic group for a client that offers X25519MLKEM768, while the TCP listener picks a post-quantum one. Browsers switch to HTTP/3 once they see the header, so most of their traffic gets the classic key exchange.", "Give the HTTP/3 (QUIC) listener the same key exchange groups as TCP, with X25519MLKEM768 first; QUIC often runs on its own TLS library or settings. Until then, removing h3 from Alt-Svc keeps browsers on TCP.", "qshift probe HOST (the line 'over HTTP/3 (QUIC)' shows the group QUIC picks)"},
	"tls-backends-mixed":         {model.LevelCritical, "The host name points to several servers (addresses) and they differ: some give current browsers post-quantum key exchange, some classic. Which one a visitor reaches is chance, so part of the traffic is not protected.", "Update every server or load balancer node behind the name to the same TLS setup with X25519MLKEM768.", "for ip in $(dig +short HOST); do openssl s_client -connect $ip:443 -servername HOST -groups X25519MLKEM768:X25519 </dev/null 2>&1 | grep -i 'group'; done"},
	"tls-pq-hello-breaks":        {model.LevelHigh, "A handshake like current browsers send (X25519MLKEM768 first, about 1.5 KB split over two TCP segments) fails, while a classic-only one works. Usually a load balancer, firewall or old TLS stack that drops large ClientHellos; browsers may not connect at all. A classic ClientHello padded to the same size tells the two causes apart: when it fails too, the size is dropped on the way; when it gets through, the X25519MLKEM768 group itself is refused.", "Size: update or reconfigure the load balancer, firewall or IPS so it accepts ClientHellos of about 1.5 KB over two TCP segments. Group: update the server's TLS library (OpenSSL 3.5 or newer) or the inspecting device.", "openssl s_client -connect HOST:443 -groups X25519MLKEM768:X25519"},
	"jwks-key-classic":           {model.LevelCritical, "The site's OpenID Connect or OAuth login tokens are signed with RSA, ECDSA or EdDSA keys (read from its published key set). A future quantum computer could forge such tokens.", "Nothing to change now: ML-DSA for JWT is RFC 9964 (May 2026) but not in common identity providers yet. Keep signing keys rotating automatically.", ""},
	"jwks-key-weak":              {model.LevelHigh, "The published login token key set has RSA keys under 2048 bits, which can be broken today.", "Rotate to RSA-2048 or larger, or ES256 / EdDSA.", ""},
	"jwks-private-key":           {model.LevelHigh, "The published login token key set contains private or shared secret key material, so anyone can sign valid tokens.", "Remove the private parts from the published set at once and replace those keys.", ""},
	"jwks-key-pq":                {model.LevelOK, "The published login token key set includes post-quantum (ML-DSA) keys.", "None needed.", ""},
	"tls-pq-kex-below-cnsa2":     {model.LevelMedium, "Post-quantum key exchange is on (X25519MLKEM768 or ML-KEM-768), but CNSA 2.0 asks for ML-KEM-1024.", "Also offer SecP384r1MLKEM1024 or MLKEM1024 (OpenSSL 3.5+) next to X25519MLKEM768: browsers do not offer the ML-KEM-1024 groups yet and keep using X25519MLKEM768. Only needed when CNSA 2.0 or the Saudi NCS-2 applies to you.", ""},
	"tls-pq-kex-unchecked":       {model.LevelInfo, "Post-quantum key exchange could not be checked: the test for X25519MLKEM768 got no answer twice (a timeout, reset or closed connection, not a refusal), and a browser-like handshake did not settle it either. Often a rate limiter or firewall that allows only a few connections per client. Not counted as offered or as missing.", "Check again later, or by hand with OpenSSL 3.5+; a handshake that completes means it is offered.", "openssl s_client -connect HOST:443 -groups X25519MLKEM768"},
	"tls-pq-kex-cnsa2":           {model.LevelOK, "The server offers ML-KEM-1024 key exchange, as CNSA 2.0 asks.", "None needed.", ""},
	"tls-no-tls13":               {model.LevelHigh, "The server does not speak TLS 1.3. Post-quantum key exchange exists only in TLS 1.3.", "Turn on TLS 1.3 (any OpenSSL 1.1.1 or newer has it).", "nginx: ssl_protocols TLSv1.2 TLSv1.3;"},
	"tls-old-version":            {model.LevelHigh, "The server accepts SSLv3, TLS 1.0 or TLS 1.1, which have known weaknesses.", "Allow only TLS 1.2 and 1.3.", "nginx: ssl_protocols TLSv1.2 TLSv1.3;  Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3"},
	"tls-weak-cipher":            {model.LevelHigh, "The server accepts RC4, 3DES, DES, export or NULL cipher suites, which can be attacked today.", "Allow only AES-GCM and ChaCha20 suites.", "nginx: ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;"},
	"tls-cipher-below-cnsa2":     {model.LevelMedium, "The server does not accept TLS_AES_256_GCM_SHA384 in TLS 1.3, so connections use AES-128-GCM or ChaCha20. Both are fine against attacks today and against quantum computers; only CNSA 2.0 (and CNSA 1.0 before it) asks for AES-256. Counted under the CNSA 2.0 profile only, info under the others.", "Allow TLS_AES_256_GCM_SHA384 next to the other TLS 1.3 suites.", "OpenSSL: Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"},
	"tls-rsa-kex":                {model.LevelMedium, "The server accepts TLS_RSA_* suites (RSA key transport). Browsers never pick them, but an old client that does gets no forward secrecy.", "Turn off the TLS_RSA_* suites and keep the ECDHE ones.", "Apache: SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20"},
	"tls-server-end-of-support":  {model.LevelHigh, "The web server's Server header names an OpenSSL version from a branch that no longer gets security fixes. A distribution build (-fips, Red Hat, Ubuntu...) is reported as medium, since distributions patch their own builds for longer.", "Update OpenSSL to a supported branch (3.5 LTS until 2030-04-08) and hide version numbers from the Server header.", "Apache: ServerTokens Prod;  nginx: server_tokens off;"},
	"ssh-no-pq-kex":              {model.LevelCritical, "The SSH server's key exchange is classic only: sessions recorded today can be decrypted later.", "Upgrade to OpenSSH 9.9+ and put mlkem768x25519-sha256 first in KexAlgorithms (sntrup761x25519-sha512, from 8.5, also helps).", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"},
	"ssh-pq-kex-below-cnsa2":     {model.LevelMedium, "SSH post-quantum key exchange is on, but CNSA 2.0 asks for ML-KEM-1024.", "Keep mlkem768x25519-sha256 first; add an ML-KEM-1024 method once your SSH software ships one.", ""},
	"ssh-pq-kex-cnsa2":           {model.LevelOK, "The SSH server offers ML-KEM-1024 key exchange.", "None needed.", ""},
	"ssh-weak-kex":               {model.LevelHigh, "The SSH server still offers SHA-1 or 1024-bit Diffie-Hellman key exchange.", "Remove them from KexAlgorithms.", ""},
	"ssh-weak-hostkey-alg":       {model.LevelHigh, "The SSH server offers SHA-1 RSA (ssh-rsa) or DSA host key signatures.", "Remove ssh-rsa and ssh-dss from HostKeyAlgorithms; rsa-sha2-512 and ssh-ed25519 stay.", ""},
	"ssh-hostkey-classic":        {model.LevelCritical, "The SSH host keys are RSA, ECDSA or Ed25519: quantum-vulnerable signatures.", "Nothing urgent: few SSH clients can use a post-quantum host key yet. OpenSSH 10.6+ offers the hybrid ssh-mldsa44-ed25519 (10.7 also ssh-mldsa87-p384): add one when your clients run OpenSSH 10.6 or newer. Keep host keys easy to replace (SSH certificates help).", ""},
	"ssh-weak-cipher":            {model.LevelHigh, "The SSH server offers weak ciphers (3DES, Blowfish, CBC modes, arcfour).", "Use only aes256-gcm@openssh.com, chacha20-poly1305@openssh.com and aes256-ctr.", ""},
	"ssh-weak-mac":               {model.LevelHigh, "The SSH server offers MD5 MACs.", "Use only hmac-sha2-512-etm@openssh.com and hmac-sha2-256-etm@openssh.com.", ""},
	"ssh-legacy-mac":             {model.LevelMedium, "The SSH server still offers SHA-1 or 64-bit MACs: not broken today, but below CNSA 2.0.", "Set MACs to hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com.", ""},
	"cert-key-rsa":               {model.LevelCritical, "A certificate with an RSA key: a future quantum computer could forge its signatures. Small keys (under 2048 bits) are weak today and reported as high.", "Plan ML-DSA-87 once your CA and clients support it; until then RSA 3072+ or ECDSA P-384 with short lifetimes.", ""},
	"cert-key-ecc":               {model.LevelCritical, "A certificate with an elliptic-curve key (ECDSA, Ed25519): quantum-vulnerable signatures.", "Plan ML-DSA-87 once your CA and clients support it; keep certificates short-lived and easy to replace.", ""},
	"cert-key-mldsa-cnsa2":       {model.LevelOK, "A certificate with an ML-DSA-87 key, as CNSA 2.0 asks.", "None needed.", ""},
	"cert-key-mldsa-below-cnsa2": {model.LevelMedium, "A post-quantum certificate (ML-DSA-44 or -65), below the ML-DSA-87 that CNSA 2.0 asks for.", "Use ML-DSA-87 where CNSA 2.0 applies.", ""},
	"cert-sig-weak-hash":         {model.LevelHigh, "A certificate signed with MD5 or SHA-1, which can be forged today. Self-signed roots are not reported: nobody checks their own signature.", "Reissue the certificate with SHA-256 or stronger.", ""},
	"cert-expired":               {model.LevelHigh, "An expired certificate. An expired self-signed root in a bundle is only a note.", "Renew it, or remove an old root from the bundle.", ""},
	"cert-expires-soon":          {model.LevelInfo, "A certificate that ends soon.", "Renew it before it ends.", ""},
	"cert-lifetime-shrinks":      {model.LevelInfo, "A public server certificate that lasts longer than its renewal may: the CA/Browser Forum limit is 200 days for certificates issued from 2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15.", "Automate the renewal (ACME). It also makes the later move to post-quantum certificates a normal renewal.", ""},
	"cert-lifetime-over-limit":   {model.LevelMedium, "A public server certificate that lasts longer than the CA/Browser Forum allows for its issue date (398, 200, 100 or 47 days), so browsers may refuse it.", "Reissue it from a public CA and automate the renewal.", ""},
	"cert-ca-p256-chrome":        {model.LevelMedium, "The certificate chains to a CA with an ECDSA P-256 key. Chrome and Edge stop trusting these on 2027-03-15 and show a full-page warning, and Apple blocks such CA certificates the same day. A P-256 root is dropped earlier by Windows (2027-02-23).", "Get a certificate from a CA whose keys are ECDSA P-384 or RSA before that date.", ""},
	"cert-chrome-root-limit":     {model.LevelHigh, "The certificate chains to a root that Chrome 153 and later trust only for certificates logged in Certificate Transparency on or before a set date (Chrome root store term limits). High when this certificate was logged after the date and Chrome refuses it; info when it still works and only its renewals need a newer root.", "Get your certificates from a chain to a newer root of your CA; most CAs switch by themselves, a pinned chain or an old ACME setting may not.", ""},
	"key-rsa":                    {model.LevelCritical, "An RSA key file. Quantum-vulnerable; under 2048 bits it is weak today (high).", "Plan ML-DSA-87 or ML-KEM-1024 once your software supports it; keep keys easy to rotate.", ""},
	"key-ecc":                    {model.LevelCritical, "An elliptic-curve key file (ECDSA, Ed25519, X25519): quantum-vulnerable.", "Plan ML-DSA-87 (signatures) or ML-KEM-1024 (key exchange); keep keys easy to rotate.", ""},
	"key-dh-params":              {model.LevelHigh, "A file of Diffie-Hellman parameters (openssl dhparam): under 2048 bits weak today (Logjam), larger ones are a note.", "Use a group of RFC 7919 with at least 3072 bits or remove the DHE cipher suites; offer X25519MLKEM768 first.", ""},
	"key-pgp":                    {model.LevelInfo, "An OpenPGP key file: its algorithm is shown, not graded.", "For a key of your own plan ML-DSA once your OpenPGP software has it; replace RSA under 2048 bits and DSA now.", ""},
	"cert-unreadable":            {model.LevelInfo, "A certificate whose key could not be read: it is not graded.", "Look at it with openssl x509 -in FILE -noout -text.", ""},
	"key-dsa":                    {model.LevelHigh, "A DSA key: deprecated today (FIPS 186-5) and quantum-vulnerable.", "Replace with ML-DSA-87 where supported, else ECDSA P-384 or Ed25519.", ""},
	"cert-sig-weak-hash-self":    {model.LevelInfo, "A self-signed certificate signed with MD5 or SHA-1. Its own signature is not checked when it is trusted, so it is only listed.", "Reissue it with SHA-256 or stronger when you next rotate it.", ""},
	"key-lms-xmss":               {model.LevelOK, "An LMS or XMSS key: stateful hash-based signatures (NIST SP 800-208), which CNSA 2.0 asks for in firmware and software signing.", "None needed. Keep the signing state in the signing device and never restore it from a copy.", ""},
	"dep-cargo-rustls-ring-only": {model.LevelMedium, "rustls built with only the ring provider, which has no post-quantum key exchange.", "Add the aws_lc_rs feature (and prefer-post-quantum before 0.23.27), or keep the default features.", ""},
	"key-slhdsa":                 {model.LevelMedium, "An SLH-DSA key: post-quantum (FIPS 205), but not a CNSA 2.0 algorithm.", "For CNSA 2.0 use ML-DSA-87 (or LMS/XMSS for firmware signing).", ""},
	"key-mldsa-cnsa2":            {model.LevelOK, "An ML-DSA-87 key.", "None needed.", ""},
	"key-mldsa-below-cnsa2":      {model.LevelMedium, "An ML-DSA-44 or -65 key, below CNSA 2.0.", "Use ML-DSA-87 where CNSA 2.0 applies.", ""},
	"key-mlkem-cnsa2":            {model.LevelOK, "An ML-KEM-1024 key.", "None needed.", ""},
	"key-mlkem-below-cnsa2":      {model.LevelMedium, "An ML-KEM-512 or -768 key, below CNSA 2.0.", "Use ML-KEM-1024 where CNSA 2.0 applies.", ""},
	"key-private-in-repo":        {model.LevelHigh, "An unencrypted private key in the repository: anyone with read access has it. Keys under test folders are skipped by default.", "Move the key to a secret store, rotate it, and remove it from the history.", ""},
	"key-encrypted-in-repo":      {model.LevelInfo, "A password protected private key in the repository: its algorithm was not read. The finding names how it is protected.", "Check it (openssl pkey -in FILE -noout -text) and keep keys in a secret store.", ""},
	"key-encrypted-weak":         {model.LevelHigh, "A private key protected with a scheme that can be broken today: PBES1 or PKCS#12 encryption (DES, RC2, RC4, 3DES), traditional OpenSSL PEM encryption (key from one MD5 round), or an old OpenSSH cipher.", "Rotate the key and keep it in a secret store; if a file is needed, write it again with PBES2 and AES-256 (openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000) or ssh-keygen -p.", ""},
	"keystore-in-repo":           {model.LevelInfo, "A Java keystore or PKCS#12 file in the repository: password protected, not read.", "List what is inside (keytool -list -v, openssl pkcs12 -info) and keep stores out of the repository.", ""},
	"go-mod-pq-tls-off":          {model.LevelMedium, "go.mod has a go line before 1.24, which keeps the hybrid ML-KEM key exchange of crypto/tls off for programs built from the module.", "Set the go line to 1.24 or newer.", ""},
	"go-tls-hybrid-default":      {model.LevelInfo, "A Go module built with Go 1.24 or newer whose code uses TLS: crypto/tls offers and prefers the hybrid X25519MLKEM768 key exchange by default. Listed, not graded: the code does not choose it, and the other side must support it too.", "None needed for the NIST or EU profile. For National Security Systems set CurvePreferences with tls.SecP384r1MLKEM1024 first (Go 1.26+).", ""},
	"java-config-weak-cipher":    {model.LevelHigh, "Java or Kotlin code reads its cipher name from a .properties file (getProperty, Spring @Value), and the file sets DES, 3DES, RC4, RC2 or Blowfish.", "Set the key in the .properties file to AES/GCM/NoPadding with a 256-bit key.", ""},
	"java-config-weak-hash":      {model.LevelHigh, "Java or Kotlin code reads its hash name from a .properties file, and the file sets MD5 or SHA-1.", "Set the key in the .properties file to SHA-384 or SHA-512.", ""},
	"java-config-classic-key":    {model.LevelCritical, "Java or Kotlin code makes or reads a key (KeyPairGenerator, KeyFactory, KeyAgreement, Signature) with an algorithm name from a .properties file, and the file sets RSA, EC, DSA, DH or an Edwards curve: quantum-vulnerable. Under 2048 bits RSA is weak today (high).", "Plan the move to ML-DSA-87 or ML-KEM-1024 once the code and its peers support them.", ""},
	"dep-end-of-support":         {model.LevelHigh, "A pinned OpenSSL or Mbed TLS version from a release branch that no longer gets security fixes.", "Move to a supported branch: OpenSSL 3.5 LTS, Mbed TLS 4.1 LTS or 3.6 LTS.", ""},
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		fmt.Fprintln(stdout, "usage: qshift explain RULE-ID   (the id in a finding, for example tls-no-pq-kex or py-cryptography-rsa-keygen)")
		return exitOK
	}
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, "usage: qshift explain RULE-ID   (the id in a finding, for example tls-no-pq-kex or py-cryptography-rsa-keygen)")
		return exitError
	}
	id := strings.ToLower(strings.TrimSpace(args[0]))
	out := func(lvl model.Level, title, what, fix, cnsa2, example string, code bool) int {
		fmt.Fprintf(stdout, "%s\n\n", title)
		fmt.Fprintf(stdout, "Level: %s (%s)\n\n", lvl, levelMeaning[lvl])
		fmt.Fprintf(stdout, "What it means: %s\n\n", what)
		if cnsa2 != "" {
			fmt.Fprintf(stdout, "CNSA 2.0: %s\n\n", cnsa2)
		}
		fmt.Fprintf(stdout, "How to fix: %s\n", fix)
		if example != "" {
			fmt.Fprintf(stdout, "\nExample: %s\n", example)
		}
		if code {
			fmt.Fprintf(stdout, "\nTo accept a finding with a reason, add a comment on its line: qshift:ignore %s <reason>\n", id)
		}
		return exitOK
	}
	if b, ok := builtin[id]; ok {
		return out(b.level, id, b.what, b.fix, "", b.seeAlso, false)
	}
	set, err := loadRules("")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	var known []string
	for _, r := range set.All() {
		if strings.EqualFold(r.ID, id) {
			what := r.Description
			if what == "" {
				what = r.Finding.Algorithm
			}
			return out(r.Level(), fmt.Sprintf("%s (%s, %s)", r.ID, r.Language, r.Finding.Algorithm), what, r.Finding.Fix, r.Finding.CNSA2, "", true)
		}
		known = append(known, r.ID)
	}
	libs, err := deps.Libraries()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	for _, l := range libs {
		lid := strings.TrimSuffix(id, "-ok")
		if l.ID == lid {
			what := l.Problem
			if l.Below != "" {
				what = "Versions before " + l.Below + " " + l.Problem + "."
				if l.Good != "" {
					what += " From " + l.Below + " on: " + l.Good
				}
			}
			lvl, _ := model.ParseLevel(l.Level)
			if lid != id {
				lvl = model.LevelOK
			}
			return out(lvl, fmt.Sprintf("%s (dependency: %s)", id, strings.Join(l.Names, ", ")), what, l.Fix, l.CNSA2, "", true)
		}
		known = append(known, l.ID)
	}
	for k := range builtin {
		known = append(known, k)
	}
	var near []string
	for _, k := range known {
		if strings.Contains(k, id) || strings.Contains(id, k) || sharedPrefix(k, id) >= 6 {
			near = append(near, k)
		}
	}
	sort.Strings(near)
	if len(near) > 8 {
		near = near[:8]
	}
	fmt.Fprintf(stderr, "no rule %q", id)
	if len(near) > 0 {
		fmt.Fprintf(stderr, "; did you mean %s?", strings.Join(near, ", "))
	}
	fmt.Fprintln(stderr, "\n(qshift rules list shows the code rules)")
	return exitError
}

func sharedPrefix(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}
