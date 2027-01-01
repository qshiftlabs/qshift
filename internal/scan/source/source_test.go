package source

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/until"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

var corpus = filepath.Join("..", "..", "..", "testdata", "source")

func builtinSet(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// key returns "path:line rule [keysize] [suppressed]" so expectations stay readable
func key(f model.Finding) string {
	s := fmt.Sprintf("%s:%d %s", f.Location.Path, f.Location.Line, f.RuleID)
	if f.KeySize > 0 {
		s += fmt.Sprintf(" %d", f.KeySize)
	}
	if f.Suppressed {
		s += " suppressed"
	}
	return s
}

func TestCorpus(t *testing.T) {
	findings, files, err := Scan(corpus, builtinSet(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if files != 71 {
		t.Errorf("files scanned = %d, want 71", files)
	}
	var got []string
	for _, f := range findings {
		got = append(got, key(f))
	}
	want := []string{
		"c/firmware.cpp:8 c-wolfssl-rsa 2048",
		"c/firmware.cpp:9 c-wolfssl-weak",
		"c/firmware.cpp:10 c-wolfssl-pq-below-cnsa2",
		"c/firmware.cpp:11 c-wolfssl-pq-cnsa2",
		"c/firmware.cpp:12 c-mbedtls-ecc",
		"c/firmware.cpp:13 c-sodium-x25519-ed25519",
		"c/mbedtls_lms.c:5 c-mbedtls-lms",
		"c/openssl_sample.c:8 c-openssl-rsa 3072",
		"c/openssl_sample.c:9 c-openssl-ec",
		"c/openssl_sample.c:10 c-openssl-ecx",
		"c/openssl_sample.c:11 c-openssl-dh-dsa",
		"c/openssl_sample.c:12 c-openssl-weak-hash",
		"c/openssl_sample.c:13 c-openssl-weak-cipher",
		"c/openssl_sample.c:14 c-openssl-tls-old",
		"c/openssl_sample.c:15 c-openssl-groups-no-pq",
		"c/openssl_sample.c:16 c-openssl-pq-below-cnsa2",
		"c/openssl_sample.c:17 c-openssl-pq-cnsa2",
		"c/openssl_sample.c:18 c-openssl-pq-below-cnsa2",
		"c/openssl_sample.c:20 c-openssl-groups-pq-removed",
		"c/openssl_sample.c:21 c-openssl-pq-cnsa2",
		"c/sodium_pq.c:5 c-sodium-xwing",
		"c/sodium_pq.c:6 c-own-mlkem-below-cnsa2",
		"c/sodium_pq.c:7 c-sodium-mldsa44",
		"c/sodium_pq.c:8 c-sodium-x25519-ed25519",
		"c/win_crypto.c:7 c-cng-classic",
		"c/win_crypto.c:8 c-cng-weak",
		"c/win_crypto.c:9 c-cng-pq-cnsa2",
		"c/win_crypto.c:10 c-capi-weak",
		"c/win_crypto.c:11 c-cng-weak suppressed",
		"conf/Caddyfile:4 conf-groups-pq-below-cnsa2",
		"conf/apache/ssl.conf:3 conf-tls-old",
		"conf/apache/ssl.conf:4 conf-groups-pq-cnsa2",
		"conf/apache/ssl.conf:5 conf-groups-no-pq",
		"conf/haproxy.cfg:2 conf-tls-old",
		"conf/haproxy.cfg:4 conf-groups-no-pq",
		"conf/nginx/legacy.conf:2 conf-tls-weak-cipher",
		"conf/nginx/nginx.conf:3 conf-groups-pq-below-cnsa2",
		"conf/nginx/nginx.conf:4 conf-tls-weak-cipher",
		"conf/nginx/sites-available/default:4 conf-tls-old",
		"conf/nginx/sites-available/default:6 conf-groups-no-pq",
		"conf/openssl.cnf:2 conf-openssl-min-protocol-old",
		"conf/openssl.cnf:3 conf-openssl-seclevel-0",
		"conf/openssl.cnf:4 conf-groups-no-pq",
		"conf/openssl.cnf:7 conf-openssl-weak-digest",
		"conf/openssl.cnf:10 conf-openssl-small-rsa 1024",
		"conf/openssl.cnf:14 conf-groups-pq-removed",
		"conf/openssl.cnf:15 conf-groups-pq-cnsa2",
		"conf/openssl.cnf:16 conf-groups-pq-removed",
		"conf/openssl.cnf:17 conf-groups-pq-below-cnsa2",
		"conf/postfix/main.cf:1 conf-tls-old",
		"conf/ssh/ssh_config.d/pq.conf:2 conf-ssh-kex-mlkem768",
		"conf/ssh/sshd_config:2 conf-ssh-kex-no-pq",
		"conf/ssh/sshd_config:2 conf-ssh-weak-kex",
		"conf/ssh/sshd_config:3 conf-ssh-weak-cipher",
		"conf/ssh/sshd_config:5 conf-ssh-legacy-mac",
		"conf/ssh/sshd_config:6 conf-ssh-weak-hostkey-alg",
		"conf/ssh/sshd_config:6 conf-ssh-hostkey-classic",
		"conf/ssh/sshd_config.d/old.conf:1 conf-ssh-weak-cipher",
		"conf/ssh/sshd_config.d/old.conf:2 conf-ssh-weak-hostkey-alg",
		"conf/ssh/sshd_config.d/old.conf:3 conf-ssh-legacy-mac",
		"conf/ssh/sshd_config.d/old.conf:4 conf-ssh-weak-kex",
		"csharp/XmlSign.cs:5 cs-xmldsig-weak",
		"csharp/XmlSign.cs:6 cs-xmldsig-classic",
		"csharp/Wallet.cs:8 cs-secp256k1",
		"csharp/Wallet.cs:9 cs-secp256k1",
		"csharp/Wallet.cs:10 cs-secp256k1",
		"csharp/Wallet.cs:11 cs-secp256k1",
		"csharp/Vulnerable.cs:8 cs-rsa 2048",
		"csharp/Vulnerable.cs:9 cs-ecdsa",
		"csharp/Vulnerable.cs:10 cs-ecdh",
		"csharp/Vulnerable.cs:11 cs-weak-hash",
		"csharp/Vulnerable.cs:12 cs-weak-hash",
		"csharp/Vulnerable.cs:13 cs-weak-cipher",
		"csharp/Vulnerable.cs:14 cs-ssl-old-protocol",
		"csharp/Vulnerable.cs:15 cs-rsa 1024",
		"csharp/Vulnerable.cs:17 cs-mlkem-below-1024",
		"csharp/Vulnerable.cs:18 cs-mlkem-1024",
		"dart/vulnerable.dart:6 dart-weak-hash",
		"dart/vulnerable.dart:7 dart-weak-password-hash",
		"dart/vulnerable.dart:10 dart-rsa 2048",
		"dart/vulnerable.dart:14 dart-ec-ecx",
		"dart/vulnerable.dart:15 dart-weak-cipher",
		"dart/vulnerable.dart:16 dart-insecure-random-secret",
		"dart/vulnerable.dart:19 dart-weak-hash suppressed",
		"erlang/auth.ex:7 erlang-weak-hash",
		"erlang/auth.ex:8 erlang-rsa 3072",
		"erlang/auth.ex:9 erlang-jwt-classic-alg",
		"erlang/auth.ex:10 erlang-tls12-cap",
		"erlang/auth.ex:12 erlang-insecure-random-secret",
		"erlang/vulnerable.erl:6 erlang-weak-hash",
		"erlang/vulnerable.erl:7 erlang-weak-hash",
		"erlang/vulnerable.erl:8 erlang-weak-hash",
		"erlang/vulnerable.erl:10 erlang-rsa 2048",
		"erlang/vulnerable.erl:11 erlang-ec-ecx",
		"erlang/vulnerable.erl:12 erlang-ec-ecx",
		"erlang/vulnerable.erl:13 erlang-dh-dsa",
		"erlang/vulnerable.erl:14 erlang-weak-cipher",
		"erlang/vulnerable.erl:15 erlang-tls-old",
		"erlang/vulnerable.erl:15 erlang-tls12-cap",
		"erlang/vulnerable.erl:16 erlang-tls12-cap",
		"erlang/vulnerable.erl:18 erlang-groups-no-pq",
		"erlang/vulnerable.erl:19 erlang-pq-cnsa2",
		"erlang/vulnerable.erl:20 erlang-insecure-random-secret",
		"erlang/vulnerable.erl:21 erlang-weak-hash suppressed",
		"go/vulnerable.go:1 go-godebug-pq-off",
		"go/vulnerable.go:16 go-rsa 2048",
		"go/vulnerable.go:17 go-ecdsa",
		"go/vulnerable.go:18 go-weak-hash",
		"go/vulnerable.go:19 go-tls-curves-no-pq",
		"go/vulnerable.go:19 go-tls-old-version",
		"go/vulnerable.go:20 go-tls-curves-pq-below-cnsa2",
		"go/vulnerable.go:21 go-mlkem-1024",
		"java/Digests.java:6 java-weak-hash",
		"java/XmlSign.java:5 java-xmldsig-weak",
		"java/XmlSign.java:6 java-xmldsig-classic",
		"java/XmlSign.java:7 java-xmldsig-weak",
		"java/XmlSign.java:8 java-xmldsig-classic",
		"java/XmlSign.java:9 java-xmldsig-classic",
		"java/Digests.java:7 java-guava-weak-hash",
		"java/Digests.java:8 java-commons-codec-weak-hash",
		"java/Wallet.java:7 java-secp256k1",
		"java/Wallet.java:8 java-secp256k1",
		"java/Wallet.java:13 java-secp256k1",
		"java/Wallet.java:14 java-secp256k1",
		"java/Vulnerable.java:12 java-keypair-classic 3072",
		"java/Vulnerable.java:14 java-signature-classic",
		"java/Vulnerable.java:15 java-keyagreement-classic",
		"java/Vulnerable.java:16 java-cipher-rsa",
		"java/Vulnerable.java:17 java-weak-hash",
		"java/Vulnerable.java:18 java-weak-cipher",
		"java/Vulnerable.java:19 java-tls-old",
		"java/Vulnerable.java:20 java-pq-below-cnsa2",
		"java/Vulnerable.java:21 java-pq-cnsa2",
		"javascript/pq.mjs:4 js-noble-pq-below-cnsa2",
		"javascript/pq.mjs:5 js-noble-pq-cnsa2",
		"javascript/pq.mjs:6 js-noble-pq-cnsa2",
		"javascript/stark.ts:3 js-stark-ecdsa",
		"javascript/stark.ts:4 js-stark-ecdsa",
		"javascript/stark.ts:5 js-stark-ecdsa",
		"javascript/tokens.js:4 js-jwt-none",
		"javascript/tokens.js:5 js-jwt-none",
		"javascript/vulnerable.js:5 js-node-keypair-classic 2048",
		"javascript/vulnerable.js:6 js-node-ecdh-dh",
		"javascript/vulnerable.js:7 js-node-weak-hash",
		"javascript/vulnerable.js:8 js-node-weak-cipher",
		"javascript/vulnerable.js:9 js-node-tls-old",
		"javascript/vulnerable.js:10 js-jwt-classic-alg",
		"javascript/vulnerable.js:13 js-pq-cnsa2",
		"javascript/webcrypto.ts:2 js-webcrypto-classic",
		"javascript/webcrypto.ts:4 js-webcrypto-classic 4096",
		"php/legacy.php:2 php-mcrypt",
		"php/vulnerable.php:9 php-openssl-rsa 2048",
		"php/vulnerable.php:10 php-openssl-ec-ecx",
		"php/vulnerable.php:11 php-openssl-weak-digest",
		"php/vulnerable.php:12 php-openssl-weak-cipher",
		"php/vulnerable.php:13 php-weak-hash",
		"php/vulnerable.php:14 php-weak-hash",
		"php/vulnerable.php:16 php-weak-password-hash",
		"php/vulnerable.php:17 php-tls-old",
		"php/vulnerable.php:18 php-tls12-cap",
		"php/vulnerable.php:19 php-phpseclib-rsa 3072",
		"php/vulnerable.php:20 php-phpseclib-ec-dh-dsa",
		"php/vulnerable.php:21 php-sodium-x25519-ed25519",
		"php/vulnerable.php:22 php-jwt-classic-alg",
		"python/chains.py:6 py-secp256k1",
		"python/chains.py:7 py-secp256k1",
		"python/chains.py:8 py-eth-account",
		"python/chains.py:9 py-eth-account",
		"python/chains.py:10 py-ecdsa-package",
		"python/pycryptodome_sample.py:4 py-pycryptodome-rsa 1024",
		"python/pycryptodome_sample.py:5 py-pycryptodome-ecc",
		"python/pycryptodome_sample.py:6 py-pycryptodome-weak-cipher",
		"python/pycryptodome_sample.py:7 py-pycryptodome-weak-cipher",
		"python/pq_keys.py:3 py-pyca-mlkem768",
		"python/pq_keys.py:4 py-pyca-pq-cnsa2",
		"python/pq_keys.py:5 py-pyca-mldsa-below-cnsa2",
		"python/pq_keys.py:6 py-pyca-pq-cnsa2",
		"python/stark.py:4 py-stark-ecdsa",
		"python/stark.py:5 py-stark-ecdsa",
		"python/tokens.py:4 py-jwt-none",
		"python/tokens.py:5 py-jwt-none",
		"python/tokens.py:6 py-jwt-classic-alg",
		"python/tokens.py:7 py-rsa-package 2048",
		"python/tokens.py:8 py-rsa-package",
		"python/vulnerable.py:7 py-cryptography-rsa-keygen 2048",
		"python/vulnerable.py:8 py-cryptography-ec-keygen",
		"python/vulnerable.py:9 py-cryptography-ed-x25519",
		"python/vulnerable.py:10 py-cryptography-dh 3072",
		"python/vulnerable.py:14 py-hashlib-md5",
		"python/vulnerable.py:15 py-hashlib-sha1",
		"python/vulnerable.py:16 py-ssl-old-protocol",
		"python/vulnerable.py:17 py-jwt-classic-alg",
		"python/vulnerable.py:19 py-hashlib-md5 suppressed",
		"ruby/vulnerable.rb:7 ruby-openssl-rsa 2048",
		"ruby/vulnerable.rb:8 ruby-openssl-ec-ecx",
		"ruby/vulnerable.rb:9 ruby-openssl-ec-ecx",
		"ruby/vulnerable.rb:10 ruby-openssl-weak-cipher",
		"ruby/vulnerable.rb:11 ruby-weak-hash",
		"ruby/vulnerable.rb:12 ruby-weak-password-hash",
		"ruby/vulnerable.rb:14 ruby-tls-old",
		"ruby/vulnerable.rb:15 ruby-tls12-cap",
		"ruby/vulnerable.rb:16 ruby-groups-no-pq",
		"ruby/vulnerable.rb:18 ruby-openssl-pq-cnsa2",
		"ruby/vulnerable.rb:19 ruby-openssl-pq-below-cnsa2",
		"ruby/vulnerable.rb:20 ruby-x25519-ed25519",
		"ruby/vulnerable.rb:21 ruby-jwt-classic-alg",
		"ruby/vulnerable.rb:22 ruby-tls-old",
		"rust/pq.rs:1 rust-rustcrypto-pq-below-cnsa2",
		"rust/pq.rs:1 rust-rustcrypto-pq-cnsa2",
		"rust/pq.rs:2 rust-awslc-pq-cnsa2",
		"rust/pq.rs:3 rust-awslc-pq-below-cnsa2",
		"rust/pq.rs:9 rust-rustcrypto-pq-below-cnsa2",
		"rust/pq.rs:10 rust-rustcrypto-pq-cnsa2",
		"rust/pq.rs:11 rust-awslc-pq-cnsa2",
		"rust/pq.rs:12 rust-oqs-cnsa2",
		"rust/pq.rs:13 rust-pqcrypto-below-cnsa2",
		"rust/pq.rs:14 rust-rustls-pq-cnsa2",
		"rust/pq.rs:15 rust-rustls-pq-cnsa2",
		"rust/stark.rs:5 rust-stark-ecdsa",
		"rust/stark.rs:6 rust-stark-ecdsa",
		"rust/stark.rs:7 rust-stark-ecdsa",
		"rust/vulnerable.rs:2 rust-ecc",
		"rust/vulnerable.rs:3 rust-ed25519-x25519",
		"rust/vulnerable.rs:9 rust-rustls-ring-provider",
		"rust/vulnerable.rs:14 rust-rsa 2048",
		"rust/vulnerable.rs:15 rust-weak-hash",
		"rust/vulnerable.rs:16 rust-weak-hash",
		"rust/vulnerable.rs:17 rust-openssl-rsa 3072",
		"rust/vulnerable.rs:19 rust-openssl-tls-old",
		"rust/vulnerable.rs:20 rust-openssl-groups-no-pq",
		"rust/vulnerable.rs:21 rust-openssl-pq-cnsa2",
		"rust/vulnerable.rs:22 rust-ring-agreement",
		"rust/vulnerable.rs:23 rust-jwt-classic-alg",
		"rust/vulnerable.rs:24 rust-rustls-kx-no-pq",
		"c/botan_keys.cpp:8 c-botan-classic 2048",
		"c/botan_keys.cpp:9 c-botan-classic",
		"c/botan_keys.cpp:10 c-botan-classic",
		"c/botan_keys.cpp:10 c-botan-dh-small 1024",
		"c/botan_keys.cpp:11 c-botan-weak",
		"c/botan_keys.cpp:13 c-botan-pq-below-cnsa2",
		"c/botan_keys.cpp:14 c-botan-pq-cnsa2",
		"go/chains.go:10 go-bls12-381",
		"go/chains.go:11 go-bls12-381",
		"go/chains.go:12 go-libp2p-classic-key",
		"go/stark.go:10 go-stark-ecdsa",
		"go/stark.go:11 go-stark-ecdsa",
		"go/stark.go:12 go-stark-ecdsa",
		"go/cosmos.go:10 go-cosmos-keys",
		"go/cosmos.go:11 go-cosmos-keys",
		"go/cosmos.go:13 go-cosmos-keys",
		"go/multiversx.go:11 go-multiversx-crypto",
		"go/multiversx.go:12 go-multiversx-crypto",
		"go/multiversx.go:13 go-multiversx-crypto",
		"go/sops.go:11 go-openpgp-classic",
		"go/sops.go:13 go-age-x25519",
		"go/sops.go:14 go-age-hybrid",
		"go/k8scert.go:8 go-k8s-selfsigned-cert",
		"go/k8skeys.go:10 go-k8s-ecdsa-key",
		"go/k8skeys.go:11 go-k8s-ecdsa-key",
		"go/k8skeys.go:12 go-k8s-ecdsa-key",
		"go/k8skeys.go:13 go-k8s-selfsigned-cert",
		"lua/jwt.lua:4 lua-jwt-classic-alg",
		"lua/jwt.lua:6 lua-rsa 2048",
		"lua/jwt.lua:10 lua-ffi-openssl-classic",
		"lua/jwt.lua:11 lua-weak-hash",
		"lua/keys.lua:5 lua-weak-hash",
		"lua/keys.lua:10 lua-rsa 3072",
		"lua/keys.lua:11 lua-rsa-default",
		"lua/keys.lua:12 lua-ec-ecx",
		"lua/keys.lua:13 lua-dh-dsa 2048",
		"lua/keys.lua:15 lua-ec-ecx",
		"lua/keys.lua:17 lua-pq-below-cnsa2",
		"lua/keys.lua:18 lua-pq-cnsa2",
		"lua/keys.lua:23 lua-weak-hash",
		"lua/keys.lua:24 lua-weak-hash",
		"lua/keys.lua:25 lua-weak-hash",
		"lua/keys.lua:31 lua-weak-cipher",
		"lua/keys.lua:32 lua-aes-128",
		"lua/keys.lua:33 lua-resty-aes-md5-kdf",
		"lua/keys.lua:35 lua-insecure-random-secret",
		"go/pgpprofile.go:9 go-openpgp-key-algo-classic",
		"go/pgpprofile.go:10 go-openpgp-key-algo-classic",
		"go/pgpprofile.go:11 go-openpgp-key-algo-pq-below-cnsa2",
		"go/pgpprofile.go:12 go-openpgp-key-algo-pq-cnsa2",
		"go/pgpprofile.go:13 go-openpgp-classic",
		"rust/bls.rs:4 rust-bls12-381",
		"rust/bls.rs:6 rust-bls12-381",
		"rust/aleo.rs:4 rust-snarkvm-account",
		"rust/aleo.rs:6 rust-snarkvm-account",
		"rust/zcash.rs:5 rust-secp256k1",
		"rust/zcash.rs:6 rust-secp256k1",
		"rust/zcash.rs:7 rust-zcash-reddsa",
		"rust/zcash.rs:8 rust-zcash-reddsa",
		"shell/.github/workflows/release.yml:7 shell-openssl-ec",
		"shell/Dockerfile:2 shell-ssh-keygen-classic",
		"shell/certs.sh:3 shell-openssl-rsa 4096",
		"shell/certs.sh:4 shell-openssl-rsa 1024",
		"shell/certs.sh:5 shell-openssl-ec",
		"shell/certs.sh:6 shell-openssl-ec",
		"shell/certs.sh:7 shell-openssl-dsa-dh 2048",
		"shell/certs.sh:8 shell-openssl-pq-below-cnsa2",
		"shell/certs.sh:9 shell-openssl-pq-cnsa2",
		"shell/certs.sh:10 shell-ssh-keygen-classic 2048",
		"shell/certs.sh:11 shell-ssh-keygen-dsa",
		"shell/certs.sh:12 shell-gpg-keygen-classic 3072",
		"go/geth.go:6 go-secp256k1",
		"go/geth.go:7 go-secp256k1",
		"rust/secp.rs:4 rust-secp256k1",
		"rust/secp.rs:5 rust-secp256k1",
		"rust/secp.rs:6 rust-secp256k1",
		"javascript/btc.ts:4 js-secp256k1-libs",
		"javascript/btc.ts:8 js-secp256k1-libs",
		"python/vulnerable.py:21 py-hashlib-sha1 suppressed",
		"swift/Crypto.swift:8 swift-cryptokit-ecc",
		"swift/Crypto.swift:9 swift-cryptokit-curve25519",
		"swift/Crypto.swift:10 swift-cryptokit-weak-hash",
		"swift/Crypto.swift:11 swift-sec-rsa 2048",
		"swift/Crypto.swift:14 swift-commoncrypto-weak-hash",
		"swift/Crypto.swift:15 swift-commoncrypto-weak-cipher",
		"swift/Crypto.swift:17 swift-tls-old",
		"swift/Crypto.swift:18 swift-tls12-cap",
		"swift/Crypto.swift:20 swift-pq-cnsa2",
		"swift/Crypto.swift:21 swift-pq-below-cnsa2",
		"swift/Crypto.swift:22 swift-pq-below-cnsa2",
		"swift/CryptoSwiftLib.swift:4 swift-cryptoswift-own-rsa",
		"swift/CryptoSwiftLib.swift:8 swift-cryptoswift-own-weak",
		"swift/CryptoSwiftLib.swift:11 swift-cryptoswift-own-weak",
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings differ\n--- got\n%s\n--- want\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSuppressionReason(t *testing.T) {
	findings, _, err := Scan(corpus, builtinSet(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[int]string{}
	for _, f := range findings {
		if f.Suppressed && f.Location.Path == "python/vulnerable.py" {
			reasons[f.Location.Line] = f.SuppressReason
		}
	}
	if reasons[19] != "cache key only, not security" || reasons[21] != "git object ids" {
		t.Errorf("suppression reasons: %v", reasons)
	}
}

func TestSuppressionUntil(t *testing.T) {
	old := until.Today
	defer func() { until.Today = old }()
	until.Today = func() string { return "2027-06-30" }
	root := t.TempDir()
	body := "import hashlib\n" +
		"a = hashlib.md5(b'a')  # qshift:ignore py-hashlib-md5 until=2027-06-30 plant scanners\n" +
		"b = hashlib.md5(b'b')  # qshift:ignore py-hashlib-md5 until=2027-06-29 plant scanners\n" +
		"c = hashlib.md5(b'c')  # qshift:ignore py-hashlib-md5 until=2027-6-1 plant scanners\n"
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var warn []string
	findings, _, err := Scan(root, builtinSet(t), Options{OnWarn: func(m string) { warn = append(warn, m) }})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, f := range findings {
		if f.RuleID == "py-hashlib-md5" {
			got[f.Location.Line] = fmt.Sprint(f.Suppressed, " ", f.SuppressReason)
		}
	}
	if got[2] != "true plant scanners (until 2027-06-30)" || got[3] != "false " || got[4] != "false " {
		t.Errorf("findings %v", got)
	}
	if len(warn) != 2 || !strings.Contains(warn[0], "a.py:3: qshift:ignore py-hashlib-md5 expired on 2027-06-29") || !strings.Contains(warn[1], "a.py:4:") || !strings.Contains(warn[1], "suppresses nothing") {
		t.Errorf("warnings %v", warn)
	}
}

func TestDefaultIgnores(t *testing.T) {
	root := t.TempDir()
	body := []byte("import hashlib\nh = hashlib.md5(b'x')\n")
	for _, p := range []string{"src/a.py", "tests/b.py", "node_modules/pkg/c.py", "src/vendor/d.py", "extra/e.py", "src/test_f.py", "Tests/g.py", ".wrangler/tmp/h.py"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	set := builtinSet(t)
	cases := []struct {
		opts Options
		want int
	}{
		{Options{}, 2},
		{Options{IgnoreDirs: []string{"extra"}}, 1},
		{Options{NoDefaultIgnores: true}, 8},
	}
	for _, c := range cases {
		_, files, err := Scan(root, set, c.opts)
		if err != nil {
			t.Fatal(err)
		}
		if files != c.want {
			t.Errorf("%+v: scanned %d files, want %d", c.opts, files, c.want)
		}
	}
}

func TestIgnoredSuffix(t *testing.T) {
	for _, n := range []string{"app.min.js", "jsrsasign-all-min.js", "x.pb.go"} {
		if !hasIgnoredSuffix(n) {
			t.Errorf("%s should be skipped", n)
		}
	}
	for _, n := range []string{"admin.js", "keygen-admin.js", "min.js"} {
		if hasIgnoredSuffix(n) {
			t.Errorf("%s should be scanned", n)
		}
	}
}

func TestIsTestFile(t *testing.T) {
	yes := []string{"enr_test.zig", "tls_test.go", "test_crypto.py", "crypto_test.py", "conftest.py", "auth.test.ts", "service.integration-test.ts", "api.e2e-spec.ts", "auth.spec.js", "KeyTest.java", "KeyTests.java", "KeyIT.java", "CryptoTests.cs", "rsa_test.c", "ssl_unittest.cc", "kem_tests.cpp",
		"KeyTest.kt", "SigningTests.swift", "key_spec.rb", "test_key.rb", "gen-test-certs.sh", "test.sh", "run_tests.sh", "test-cmd.sh",
		"rabbit_ssl_SUITE.erl", "couch_hash_tests.erl", "auth_test.exs"}
	no := []string{"tls.go", "testing.py", "attest.py", "latest.js", "Contest.cs", "protest.go", "latest.c", "attest.cpp",
		"Init.java", "SecurityAudit.java", "Toolkit.java", "Latest.java", "Attest.kt", "Contests.cs", "Requests.swift",
		"attest.sh", "latest.sh", "contest.bash", "gen-certs.sh", "couch_hash.erl", "auth.ex", "test_helper.exs"}
	for _, n := range yes {
		if !IsTestFile(n) {
			t.Errorf("%s should be a test file", n)
		}
	}
	for _, n := range no {
		if IsTestFile(n) {
			t.Errorf("%s should not be a test file", n)
		}
	}
}

func TestDowngradeAndDoctest(t *testing.T) {
	set := builtinSet(t)
	src := "import hashlib\nh = hashlib.md5(b'x', usedforsecurity=False)\n    >>> hashlib.sha1()\ns = hashlib.sha1(b'x')\n"
	fs := ScanFile("a.py", "python", []byte(src), set.ForLanguage("python"))
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2 (doctest line skipped): %+v", len(fs), fs)
	}
	if fs[0].Location.Line != 2 || fs[0].Level != model.LevelInfo || !strings.Contains(fs[0].Description, "usedforsecurity") {
		t.Errorf("downgraded finding: %+v", fs[0])
	}
	if fs[1].Location.Line != 4 || fs[1].Level != model.LevelHigh {
		t.Errorf("plain sha1: %+v", fs[1])
	}
}

func TestColumnAndSnippet(t *testing.T) {
	set := builtinSet(t)
	src := "import hashlib\n\n    h = hashlib.md5(b'x')\r\n"
	fs := ScanFile("a.py", "python", []byte(src), set.ForLanguage("python"))
	if len(fs) != 1 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.Location.Line != 3 || f.Location.Column != 9 || f.Snippet != "h = hashlib.md5(b'x')" {
		t.Errorf("location/snippet: %+v", f)
	}
}

func TestLanguageOf(t *testing.T) {
	cases := map[string]string{
		"etc/ssh/sshd_config":                ConfLanguage,
		"roles/ssh/templates/sshd_config.j2": ConfLanguage,
		"nginx/sites-enabled/default":        ConfLanguage,
		"deploy/haproxy.cfg":                 ConfLanguage,
		"Caddyfile":                          ConfLanguage,
		"openssl.cnf":                        ConfLanguage,
		"app/main.py":                        "python",
		"README.md":                          "",
		"nginx.conf.tmpl":                    ConfLanguage,
		"nginx/snippets/ssl-params":          ConfLanguage,
		"nginx/snippets/README.md":           "",
		"nginx/sites-available/example.com":  ConfLanguage,
		"src/App.vue":                        "javascript",
		"Pages/Login.cshtml":                 "csharp",
		"src/main/scala/Sign.scala":          "java",
		"ios/Crypto.mm":                      "c",
		"analysis/fit.m":                     "",
		"deploy/ingress.yaml":                K8sLanguage,
		"charts/app/templates/cert.yml":      K8sLanguage,
		"nginx/conf.d/notes.yaml":            K8sLanguage,
		"jre/conf/security/java.security":    ConfLanguage,
		"vpn/client.ovpn":                    ConfLanguage,
		"src/Web/Web.config":                 ConfLanguage,
		"src/Web/Web.Release.config":         ConfLanguage,
		"bin/MyApp.exe.config":               ConfLanguage,
		"src/App.config":                     ConfLanguage,
		"tools/nuget.config":                 "",
		"bastion/sshd_config_pq":             ConfLanguage,
		"etc/ssh/ssh_config.hardened":        ConfLanguage,
		"docs/sshd_config.md":                "",
		"src/couch/src/couch_hash.erl":       "erlang",
		"include/couch_db.hrl":               "erlang",
		"lib/plug/crypto.ex":                 "erlang",
		"config/runtime.exs":                 "erlang",
	}
	for rel, want := range cases {
		if got := LanguageOf(rel); got != want {
			t.Errorf("LanguageOf(%q) = %q, want %q", rel, got, want)
		}
	}
}

func TestGodebugSettingNotProse(t *testing.T) {
	set := builtinSet(t)
	src := `//go:debug tlsmlkem=0
package main

import "os"

func main() {
	os.Setenv("GODEBUG", "tlsmlkem=0")
	env := []string{"GODEBUG=x509sha1=1,tlssecpmlkem=0,tlsrsakex=1"}
	fix := "Remove tlsmlkem=0 / tlssecpmlkem=0 from go.mod (GODEBUG default tlsmlkem=0)."
	_, _ = env, fix
}
`
	var lines, weak []int
	for _, f := range ScanFile("m.go", "go", []byte(src), set.ForLanguage("go")) {
		switch f.RuleID {
		case "go-godebug-pq-off":
			lines = append(lines, f.Location.Line)
		case "go-godebug-weak":
			weak = append(weak, f.Location.Line)
		}
	}
	if fmt.Sprint(lines) != "[1 7 8]" {
		t.Errorf("go-godebug-pq-off on lines %v, want [1 7 8] (not the prose on line 9)", lines)
	}
	if fmt.Sprint(weak) != "[8]" {
		t.Errorf("go-godebug-weak on lines %v, want [8]", weak)
	}
}

func TestDanglingSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing/sw.js", filepath.Join(root, "sw.js")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	findings, files, err := Scan(root, builtinSet(t), Options{})
	if err != nil {
		t.Fatalf("dangling link stopped the scan: %v", err)
	}
	if files != 1 || len(findings) != 1 {
		t.Errorf("files %d, findings %d", files, len(findings))
	}
}

func TestShebangScripts(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"bin/rotate":              "#!/usr/bin/env python3\nimport hashlib\nhashlib.md5(b'x')\n",
		"bin/sign":                "#!/usr/bin/node\nconst crypto = require('crypto');\ncrypto.createHash('sha1');\n",
		"bin/deploy":              "#!/bin/sh\n# python hashlib.md5 in a shell script\necho hashlib.md5\nopenssl genrsa -out k.pem 2048\n",
		"bin/notes":               "import hashlib\nhashlib.md5(b'x')\n",
		"bin/pythonic":            "#!/usr/bin/pythonic\nimport hashlib\nhashlib.md5(b'x')\n",
		"utils/gen-test-certs.sh": "openssl genrsa -out ca.key 4096\n",
	}
	for rel, src := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	findings, n, err := Scan(root, builtinSet(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, f.Location.Path+" "+f.RuleID)
	}
	if n != 3 || strings.Join(got, ",") != "bin/deploy shell-openssl-rsa,bin/rotate py-hashlib-md5,bin/sign js-node-weak-hash" {
		t.Errorf("files %d, findings %v", n, got)
	}
}

type ruleCase struct {
	name, file, lang, src string
	want                  []string
	level                 model.Level
}

func TestRuleCases(t *testing.T) {
	set := builtinSet(t)
	for _, c := range ruleCases {
		fs := ScanFile(c.file, c.lang, []byte(c.src), set.ForLanguage(c.lang))
		var got []string
		for _, f := range fs {
			got = append(got, f.RuleID)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: rules %v, want %v", c.name, got, c.want)
			continue
		}
		if c.level != "" && len(fs) > 0 && fs[0].Level != c.level {
			t.Errorf("%s: level %s, want %s", c.name, fs[0].Level, c.level)
		}
	}
}

// CloudFormation templates in .json and .template files are found by their content, other JSON leaves no trace
func TestCloudFormationJSON(t *testing.T) {
	dir := t.TempDir()
	tmpl := "{\n  \"Resources\": {\n    \"K\": {\n      \"Type\": \"AWS::KMS::Key\",\n      \"Properties\": {\n        \"KeySpec\": \"RSA_2048\"\n      }\n    }\n  }\n}\n"
	for name, body := range map[string]string{
		"stack.json":          tmpl,
		"old.template":        tmpl,
		"yaml.template":       "Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P256\n",
		"test/stack.json":     tmpl,
		"settings.json":       "{\"KeySpec\": \"fast\"}",
		"page.template":       "Size: RSA_2048",
		"package-lock.json":   tmpl,
		"data/big.json":       "{\"a\": \"" + strings.Repeat("x", maxFileBytes) + "\"}",
		"data/utf16-bom.json": "\xff\xfe{\x00}\x00",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var shown, skipped []string
	fs, files, err := Scan(dir, builtinSet(t), Options{OnFile: func(l string) { shown = append(shown, l) }, OnSkip: func(rel string, _ error) { skipped = append(skipped, rel) }})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, fmt.Sprintf("%s:%d %s %d", f.Location.Path, f.Location.Line, f.RuleID, f.KeySize))
	}
	want := []string{"old.template:6 cfn-kms-rsa 2048", "stack.json:6 cfn-kms-rsa 2048", "yaml.template:5 cfn-kms-ecc 0"}
	slices.Sort(got)
	if !slices.Equal(got, want) || files != 3 || len(skipped) > 0 || !slices.Equal(shown, []string{"CloudFormation", "CloudFormation", "CloudFormation"}) {
		t.Errorf("findings %v, files %d, shown %v, skipped %v", got, files, shown, skipped)
	}
}

// device exports and cloud key requests are told apart from other .rsc, .scf and .json files by their content
func TestDeviceAndCloudKeyFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"router.rsc":     "# by RouterOS 7.20\n/ip ipsec peer\nadd address=10.0.0.1 enc-algorithms=aes-256-cbc,\\\n    3des secret=\"my key\" hash-algorithm=\\\n    md5\n",
		"windows.rsc":    "\x00\x01dh-group=modp1024",
		"other.rsc":      "dh-group=modp1024",
		"unit.scf":       "ltm cipher rule /Common/r {\n    dh-groups DEFAULT\n}\n",
		"desktop.scf":    "[Shell]\nCommand=2\n",
		"kms.json":       "{\n  \"versionTemplate\": {\n    \"algorithm\": \"RSA_DECRYPT_OAEP_2048_SHA256\"\n  }\n}\n",
		"arm.json":       "{\n  \"type\": \"Microsoft.KeyVault/vaults/keys\",\n  \"properties\": {\n    \"kty\": \"RSA\",\n    \"keySize\": 2048\n  }\n}\n",
		"panos.xml":      "<config>\n<ike-crypto-profiles>\n<encryption><member>3des</member></encryption>\n</ike-crypto-profiles>\n<ike-crypto-profile>default</ike-crypto-profile>\n</config>\n",
		"novpn.xml":      "<config>\n<ike-crypto-profiles>\n<encryption><member>3des</member></encryption>\n</ike-crypto-profiles>\n</config>\n",
		"layout.xml":     "<list>\n<member>3des</member>\n</list>\n",
		"pom.xml":        "<ike-crypto-profiles>\n<encryption><member>3des</member></encryption>\n",
		"vault.bicep":    "resource k 'Microsoft.KeyVault/vaults/keys@2024-11-01' = {\n  //kty: 'RSA'\n  properties: {\n    kty: 'RSA'\n    keySize: 3072\n  }\n}\n",
		"other.bicep":    "param kind string = 'RSA'\n",
		"aws.json":       "{\n  \"KeySpec\": \"RSA_2048\"\n}\n",
		"discovery.json": "{\"algorithm\": {\"enum\": [\"RSA_SIGN_PSS_2048_SHA256\"]}}",
		"public.json":    "{\"kty\": \"RSA\", \"note\": \"not an Azure request\"}",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fs, files, err := Scan(dir, builtinSet(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, fmt.Sprintf("%s:%d %s %d", f.Location.Path, f.Location.Line, f.RuleID, f.KeySize))
		if strings.Contains(f.Snippet, "my key") {
			t.Errorf("secret in the snippet %q", f.Snippet)
		}
	}
	want := []string{"arm.json:4 json-azure-key-rsa 2048", "aws.json:2 json-aws-kms-rsa 2048", "kms.json:3 json-gcp-kms-rsa 2048",
		"panos.xml:3 conf-panos-ike-weak 0", "router.rsc:3 conf-mikrotik-ike-weak 0",
		"router.rsc:4 conf-mikrotik-ike-weak 0", "unit.scf:2 conf-f5-dh-groups-no-pq 0", "vault.bicep:4 json-azure-key-rsa 3072"}
	slices.Sort(got)
	if !slices.Equal(got, want) || files != 8 {
		t.Errorf("findings %v, files %d", got, files)
	}
}

func TestHideSecrets(t *testing.T) {
	for _, c := range []struct{ prev, line, want string }{
		{"", `add enc-algorithm=3des secret=1234567 name=a`, `add enc-algorithm=3des secret=*** name=a`},
		{"", `add ppk-secret="a b\"c" dh-group=ecp384`, `add ppk-secret=*** dh-group=ecp384`},
		{"", `add secret=($a . "x y"); /ip ipsec profile add dh-group=modp1024`, `add secret=***; /ip ipsec profile add dh-group=modp1024`},
		{"", `create net ipsec ike-peer p preshared-key abc phase1-encrypt-algorithm 3des`, `create net ipsec ike-peer p preshared-key *** phase1-encrypt-algorithm 3des`},
		{"", `create ltm profile client-ssl q { passphrase abc options { no-tlsv1.3 } }`, `create ltm profile client-ssl q { passphrase *** options { no-tlsv1.3 } }`},
		{"", `dh-group group2; pre-shared-key ascii-text "abc";`, `dh-group group2; pre-shared-key ascii-text ***;`},
		{"", `<phash>abc</phash><member>group2</member><key>def</key>`, `<phash>***</phash><member>group2</member><key>***</key>`},
		{"", `{"password":"a\"b","kty":"RSA","client_secret": "c"}`, `{"password":***,"kty":"RSA","client_secret": ***}`},
		{"", `<machineKey validationKey="AB" decryptionKey='CD' validation="SHA1" />`, `<machineKey validationKey=*** decryptionKey=*** validation="SHA1" />`},
		{`add secret=abc\`, `    def dh-group=ecp384`, `*** dh-group=ecp384`},
		{`add secret=abc name=\`, `    def dh-group=ecp384`, `def dh-group=ecp384`},
		{`add secret="correct horse \`, `    battery LEAK" dh-group=ecp384`, `*** dh-group=ecp384`},
		{"", `{"adminPassword":{"value":"P4ss"},"kty":"RSA"}`, `{"adminPassword":{***},"kty":"RSA"}`},
		{"", `{"tokens":["a","b"],"secretAccessKey":"wJ","pwd":"x"}`, `{"tokens":[***],"secretAccessKey":***,"pwd":***}`},
		{"", `{"kty":"RSA","d":"abcdefghijkl","e":"AQAB"}`, `{"kty":"RSA","d":***,"e":"AQAB"}`},
		{"", `<authpwd>a</authpwd><secret><![CDATA[a<b]]></secret>`, `<authpwd>***</authpwd><secret>***</secret>`},
		{"", `snmp-server user u g v3 auth md5 abc priv aes 256 def`, `snmp-server user u g v3 auth md5 *** priv aes 256 ***`},
		{"", `ntp authentication-key 1 md5 abc`, `ntp authentication-key 1 md5 ***`},
		//settings about passwords and keys are no secrets
		{"", `password_encryption = md5`, `password_encryption = md5`},
		{"", `"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"`, `"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"`},
		{"", `ssh-keygen -t rsa`, `ssh-keygen -t rsa`},
		{"", `authentication-method pre-shared-keys;`, `authentication-method pre-shared-keys;`},
	} {
		if got := hideSecrets([]string{c.prev, c.line}, 1, c.line, true); got != c.want {
			t.Errorf("%q after %q: got %q", c.line, c.prev, got)
		}
	}
}

// every example of a config rule, with a secret in each form written on all of its lines
func TestNoSecretInSnippets(t *testing.T) {
	const secret = "ZQXVALUE"
	forms := []string{` secret=ZQXVALUE`, ` secret="a ZQXVALUE"`, ` password: ZQXVALUE`, ` "password": "ZQXVALUE"`, ` <phash>ZQXVALUE</phash>`, ` <key>ZQXVALUE</key>`,
		` preshared-key ZQXVALUE`, ` pre-shared-key ascii-text "ZQXVALUE"`, ` passphrase ZQXVALUE`, ` psksecret ENC ZQXVALUE`, ` client_secret='ZQXVALUE'`,
		` auth md5 ZQXVALUE`, ` apiKey: "ZQXVALUE"`, ` privateKey=ZQXVALUE`, ` token = ZQXVALUE`}
	n := 0
	for _, r := range builtinSet(t).All() {
		if r.Examples == nil || r.Language != ConfLanguage && r.Language != K8sLanguage {
			continue
		}
		name := r.Examples.File
		if name == "" {
			name = exampleFile[r.Language]
		}
		for _, code := range r.Examples.Finds {
			for _, form := range forms {
				for _, text := range []string{strings.ReplaceAll(code, "\n", form+"\n") + form, form[1:] + " " + code} {
					for _, f := range ScanFile(name, r.Language, []byte(text), []*rules.Rule{r}) {
						n++
						if strings.Contains(f.Snippet, secret) {
							t.Errorf("rule %s, %s: %s", r.ID, form, f.Snippet)
						}
					}
				}
			}
		}
	}
	if n < 1000 {
		t.Errorf("only %d findings looked at", n)
	}
}

func TestHideOptions(t *testing.T) {
	for line, want := range map[string]string{
		`keytool -genkeypair -keyalg RSA -storepass changeit -keypass "a b" -alias x`: `keytool -genkeypair -keyalg RSA -storepass *** -keypass *** -alias x`,
		`openssl genrsa -aes256 -passout pass:abc -out k.pem 2048`:                    `openssl genrsa -aes256 -passout pass:*** -out k.pem 2048`,
		`openssl pkcs12 -export -passin env:P -passout pass:$PW -inkey k.pem`:         `openssl pkcs12 -export -passin env:P -passout pass:*** -inkey k.pem`,
		`ssh-keygen -t rsa -b 2048 -N "" -f id`:                                       `ssh-keygen -t rsa -b 2048 -N *** -f id`,
		`ssh-keygen -t rsa -N 'x y' -C me`:                                            `ssh-keygen -t rsa -N *** -C me`,
		`openssl req -newkey rsa:2048 -nodes -keyout k.pem`:                           `openssl req -newkey rsa:2048 -nodes -keyout k.pem`,
		`gpg --batch --passphrase abc --quick-gen-key me rsa2048`:                     `gpg --batch --passphrase *** --quick-gen-key me rsa2048`,
	} {
		if got := hideOptions(line); got != want {
			t.Errorf("%q: got %q", line, got)
		}
	}
}

// one-line files: the snippet shows the match, not the start of the file, and no secrets
func TestOneLineFiles(t *testing.T) {
	set := builtinSet(t)
	line := `<config><phash>abcSECRET</phash>` + strings.Repeat("<a>b</a>", 200) + `<ike-crypto-profiles><dh-group><member>group2</member></dh-group></ike-crypto-profiles><ike-crypto-profile>d</ike-crypto-profile><key>xSECRET</key></config>`
	fs := ScanFile("fw.xml", ConfLanguage, []byte(line), set.ForLanguage(ConfLanguage))
	if len(fs) != 1 || !strings.Contains(fs[0].Snippet, "group2") || strings.Contains(fs[0].Snippet, "SECRET") || len(fs[0].Snippet) > maxSnippetChars+3 {
		t.Errorf("findings %+v", fs)
	}
}

func TestXMLComments(t *testing.T) {
	set := builtinSet(t)
	wrap := func(s string) []byte {
		return []byte("<ike-crypto-profiles>\n" + s + "\n</ike-crypto-profiles>\n<ike-crypto-profile>d</ike-crypto-profile>\n")
	}
	m := "<dh-group><member>group2</member></dh-group>"
	for s, want := range map[string]int{
		m:                              1,
		"<!-- " + m + " -->":           0,
		"<!--\n" + m + "\n-->":         0,
		"<!-- a --> " + m:              1,
		"<!-- a\nb --> " + m:           1,
		m + " <!-- a":                  1,
		"<!-- a --><!-- " + m + " -->": 0,
		"<!-- qshift:ignore conf-panos-dh-weak old peer -->\n" + m: 0,
	} {
		n := 0
		for _, f := range ScanFile("fw.xml", ConfLanguage, wrap(s), set.ForLanguage(ConfLanguage)) {
			if !f.Suppressed {
				n++
			}
		}
		if n != want {
			t.Errorf("%q: %d findings, want %d", s, n, want)
		}
	}
}

// a tunnel with a post-quantum method does not hide the classic ones next to it
func TestTunnels(t *testing.T) {
	set := builtinSet(t)
	edit := func(name, body string) string {
		return "    edit \"" + name + "\"\n" + body + "    next\n"
	}
	forti := func(p1, p2 string) string {
		return "config vpn ipsec phase1-interface\n" + p1 + "end\nconfig vpn ipsec phase2-interface\n" + p2 + "end\n"
	}
	panos := func(profiles, gateways string) string {
		return "<config>\n<gateway>\n" + gateways + "</gateway>\n<ike-crypto-profiles>\n" + profiles + "</ike-crypto-profiles>\n</config>\n"
	}
	profile := func(name, more string) string {
		return "<entry name=\"" + name + "\">\n<dh-group>\n<member>group20</member>\n</dh-group>\n" + more + "</entry>\n"
	}
	gateway := func(name, profile, more string) string {
		return "<entry name=\"" + name + "\">\n<ike-crypto-profile>" + profile + "</ike-crypto-profile>\n" + more + "</entry>\n"
	}
	ppk := "<pq-ppk>\n<enabled>yes</enabled>\n</pq-ppk>\n"
	junos := "set security ike proposal P dh-group group20\nset security ike proposal Q dh-group group19\nset security ike policy A proposals P\nset security ike policy B proposals [ Q ]\n" +
		"set security ike gateway GA ike-policy A\nset security ike gateway GB ike-policy B\nset security ipsec policy V perfect-forward-secrecy keys group20\n"
	braces := "security {\n ike {\n  proposal P {\n   dh-group group20;\n  }\n  policy A {\n   proposals P;\n  }\n  gateway GA {\n   ike-policy A;\n   ppk-profile K;\n  }\n  gateway GB {\n   ike-policy A;\n  }\n }\n}\n"
	for _, c := range []struct {
		name, file, body string
		want             []int
	}{
		{"forti, one of two", "a.conf", forti(edit("a", "set dhgrp 20\nset addke1 37\n")+edit("b", "set dhgrp 20\n"), ""), []int{7}},
		{"forti, switched off", "a.conf", forti(edit("a", "set dhgrp 20\nset addke1 none\n")+edit("b", "set dhgrp 20\nset addke1 0\n"), ""), []int{3, 7}},
		{"forti, phase 2 of both", "a.conf", forti(edit("a", "set dhgrp 20\nset addke1 37\n")+edit("b", "set dhgrp 20\n"),
			edit("x", "set phase1name \"a\"\nset dhgrp 20\n")+edit("y", "set phase1name \"b\"\nset dhgrp 20\n")), []int{7, 17}},
		{"forti, preshared key", "a.conf", forti(edit("a", "set dhgrp 20\nset ppk require\n"), ""), nil},
		{"panos, kem in one profile", "a.xml", panos(profile("p", "")+profile("q", "<ake>\n<ake-1>\n<member>ml-kem-1024</member>\n</ake-1>\n</ake>\n"), gateway("g", "p", "")+gateway("h", "q", "")), []int{13}},
		{"panos, preshared key", "a.xml", panos(profile("p", ""), gateway("g", "p", ppk)), nil},
		{"panos, preshared key on one of two gateways", "a.xml", panos(profile("p", ""), gateway("g", "p", ppk)+gateway("h", "p", "")), []int{16}},
		{"panos, set commands", "a.conf", "set network ike crypto-profiles ike-crypto-profiles P dh-group group20\nset network ike crypto-profiles ike-crypto-profiles Q dh-group group20\nset network ike crypto-profiles ike-crypto-profiles Q ake ake-1 ml-kem-1024\n", []int{1}},
		{"junos, none", "a.conf", junos, []int{1, 2, 7}},
		{"junos, one of two", "a.conf", junos + "set security ike gateway GA ppk-profile K\n", []int{2, 7}},
		{"junos, both", "a.conf", junos + "set security ike gateway GA ppk-profile K\nset security ike gateway GB ppk-profile K\n", nil},
		{"junos braces, shared proposal", "a.conf", braces, []int{4}},
		{"cisco, one of two proposals", "a.cfg", "crypto ikev2 proposal A\n encryption aes-gcm-256\n pqc mlkem768 optional\n group 20\n!\ncrypto ikev2 proposal B\n encryption aes-gcm-256\n group 20\n!\ncrypto ipsec profile V\n set pfs group20\n", []int{8, 11}},
		{"cisco, one of two peers", "a.cfg", "crypto ikev2 proposal A\n group 20\ncrypto ikev2 keyring K\n peer X\n  ppk manual id 1 key 6 a\n peer Y\n  pre-shared-key b\n", []int{2}},
		{"cisco, all peers, ikev1 left", "a.cfg", "crypto ikev2 proposal A\n group 20\ncrypto ikev2 keyring K\n peer X\n  ppk manual id 1 key 6 a\ncrypto isakmp policy 1\n encr aes 256\n group 14\n", []int{8}},
		{"cisco, policy names a proposal", "a.cfg", "crypto ikev2 proposal A\n pqc mlkem1024\n group 20\ncrypto ikev2 policy P\n proposal A\ncrypto ipsec profile V\n set pfs group20\n", nil},
		{"cisco, two ppk in one peer", "a.cfg", "crypto ikev2 proposal A\n group 20\ncrypto ikev2 keyring K\n peer X\n  ppk manual id 1 key 6 a\n  ppk dynamic b\n peer Y\n  pre-shared-key b\n", []int{2}},
		{"junos, note above a gateway", "a.conf", "security {\n ike {\n  proposal PA {\n   dh-group group20;\n  }\n  proposal PB {\n   dh-group group20;\n  }\n  policy A { proposals PA; }\n  policy B { proposals PB; }\n  gateway G1 { ike-policy A; ppk-profile K; }\n  /* branch office */\n  gateway G2 { ike-policy B; }\n }\n}\n", []int{7}},
		{"junos, deactivate", "a.conf", "set security ike proposal PA dh-group group20\nset security ike proposal PB dh-group group20\nset security ike policy A proposals PA\nset security ike policy B proposals PB\nset security ike gateway G1 ike-policy A\nset security ike gateway G1 ppk-profile K\ndeactivate security ike gateway G1 dead-peer-detection\nset security ike gateway G2 ike-policy B\n", []int{2}},
		{"panorama, two templates", "p.conf", "set template A config network ike crypto-profiles ike-crypto-profiles default dh-group group20\nset template A config network ike crypto-profiles ike-crypto-profiles default ake-1 ml-kem-1024\nset template B config network ike crypto-profiles ike-crypto-profiles default dh-group group20\n", []int{3}},
		{"routeros, one of two", "a.rsc", "/ip ipsec profile\nadd dh-group=ecp384 name=a ppk=psk\nadd dh-group=ecp384 \\\n    name=b\n/ip ipsec proposal\nadd name=p pfs-group=ecp384\n", []int{3, 6}},
		{"routeros, over two lines", "a.rsc", "/ip ipsec profile\nadd dh-group=ecp384 \\\n    name=a ppk=qkd\n/ip ipsec proposal\nadd name=p pfs-group=ecp384\n", nil},
		{"routeros, off", "a.rsc", "/ip ipsec profile\nadd dh-group=ecp384 name=a ppk=no\n", []int{2}},
	} {
		var got []int
		for _, f := range ScanFile(c.file, ConfLanguage, []byte(c.body), set.ForLanguage(ConfLanguage)) {
			if strings.HasSuffix(f.RuleID, "-ike-no-pq") {
				got = append(got, f.Location.Line)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.name, got, c.want)
		}
	}
}

// one good entry of a file says nothing about the others
func TestScopes(t *testing.T) {
	set := builtinSet(t)
	for _, c := range []struct {
		file, rule, body string
		want             []int
	}{
		{"wg0.conf", "conf-wireguard-no-psk", "[Interface]\nPrivateKey = a\n\n[Peer]\nPublicKey = b\nPresharedKey = c\nAllowedIPs = 10.0.0.2/32\n\n[Peer]\nPublicKey = d\nAllowedIPs = 10.0.0.3/32\n\n[Peer]\n#PresharedKey = e\nAllowedIPs = 10.0.0.4/32\n", []int{9, 13}},
		{"dynamic.yaml", "k8s-proxy-groups-no-pq", "tls:\n  options:\n    default:\n      curvePreferences:\n        - X25519MLKEM768\n        - CurveP384\n    old:\n      curvePreferences:\n      - CurveP256\n      #- X25519MLKEM768\n    inline:\n      curvePreferences: [CurveP521] #MLKEM later\n    good:\n      curvePreferences: [X25519MLKEM768, CurveP521]\n", []int{8, 12}},
		{"keys.json", "json-azure-key-rsa", "[\n{\"kty\": \"RSA\", \"n\": \"a\", \"e\": \"AQAB\"},\n{\n \"kty\": \"RSA\",\n \"key_size\": 2048,\n \"attributes\": {\"n\": 1}\n}\n]\n", []int{4}},
	} {
		lang := LanguageOf(c.file)
		if lang == "" {
			lang = maybeByContent(c.file)
		}
		var got []int
		for _, f := range ScanFile(c.file, lang, []byte(c.body), set.ForLanguage(lang)) {
			if f.RuleID == c.rule {
				got = append(got, f.Location.Line)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: lines %v, want %v", c.rule, got, c.want)
		}
	}
}

// files of other products and settings that only look alike
func TestDeviceRulesElsewhere(t *testing.T) {
	set := builtinSet(t)
	for name, body := range map[string]string{
		"app.properties": "ssl.cert=/etc/certificates/a.pem\nkey-size=2048\n",
		"arista.cfg":     "management ssh\n   key-exchange curve25519-sha256 ecdh-sha2-nistp521\n",
		"jwks.json":      "{\n  \"keys\" : [ {\n    \"kty\" : \"RSA\",\n    \"key_ops\" : [ \"verify\" ],\n    \"n\" : \"abc\",\n    \"e\" : \"AQAB\"\n  } ]\n}\n",
		"form.json":      "{\"fields\": [{\"name\": \"key_type\", \"defaultValue\": \"RSA\"},\n{\"name\": \"key_size\", \"defaultValue\": \"2048\"}]}",
		"groups.xml":     "<ike-crypto-profiles>\n</ike-crypto-profiles>\n<ike-crypto-profile>d</ike-crypto-profile>\n<source-user>\n<member>group1</member>\n</source-user>\n<source>\n<member>group2</member>\n<member>group20</member>\n</source>\n",
	} {
		lang := LanguageOf(name)
		if lang == "" {
			lang = maybeByContent(name)
		}
		for _, f := range ScanFile(name, lang, []byte(body), set.ForLanguage(lang)) {
			t.Errorf("%s: %s on line %d", name, f.RuleID, f.Location.Line)
		}
	}
	//a path in quotes does not open a comment
	bicep := "resource k 'Microsoft.KeyVault/vaults/keys@2024-11-01' = {\n  tags: {\n    scope: '/api/*'\n  }\n  properties: {\n    kty: 'RSA'\n  }\n}\n"
	if fs := ScanFile("k.bicep", K8sLanguage, []byte(bicep), set.ForLanguage(K8sLanguage)); len(fs) != 1 {
		t.Errorf("bicep: %d findings", len(fs))
	}
}

// saved device configurations can be larger than a source file
func TestBigDeviceConfig(t *testing.T) {
	dir := t.TempDir()
	body := "<config>\n<ike-crypto-profiles>\n<dh-group><member>group2</member></dh-group>\n</ike-crypto-profiles>\n<ike-crypto-profile>d</ike-crypto-profile>\n" + strings.Repeat("<a>b</a>\n", 400000) + "</config>\n"
	if err := os.WriteFile(filepath.Join(dir, "fw.xml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, files, err := Scan(dir, builtinSet(t), Options{})
	if err != nil || files != 1 || len(fs) != 1 {
		t.Errorf("files %d, findings %d, %v", files, len(fs), err)
	}
}

// the examples of a rule are scanned without the check which files are read at all: a rule for files that are never read must fail here
func TestRuleExamplesAreReadByAScan(t *testing.T) {
	for _, r := range builtinSet(t).All() {
		if r.Examples == nil {
			continue
		}
		name := r.Examples.File
		if name == "" {
			name = exampleFile[r.Language]
		}
		for _, code := range r.Examples.Finds {
			lang := LanguageOf(name)
			known := true
			if lang == "" {
				lang = maybeByContent(name)
				known = knownContent(lang, []byte(code))
			}
			if lang != r.Language || !known || !hasTLSSettings(name, lang, []byte(code)) {
				t.Errorf("rule %s: a scan does not read %s (language %q) with\n%s", r.ID, name, lang, code)
			}
		}
	}
}

// every built-in rule needs a hit in the corpus, a positive rule case or an example it finds (TestBuiltinRuleExamples)
func TestEveryRuleHasACase(t *testing.T) {
	set := builtinSet(t)
	hit := map[string]bool{}
	findings, _, err := Scan(corpus, set, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		hit[f.RuleID] = true
	}
	for _, c := range ruleCases {
		for _, id := range c.want {
			hit[id] = true
		}
	}
	for _, r := range set.All() {
		if !hit[r.ID] && (r.Examples == nil || len(r.Examples.Finds) == 0) {
			t.Errorf("rule %s has no corpus hit and no rule case", r.ID)
		}
	}
}

var ruleCases = []ruleCase{
	{"psa crypto through the project header", "identity.c", "c", "#include \"meter.h\"\nrc = generate(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256, PSA_ALG_ECDSA(PSA_ALG_SHA_256), &k);\nrc = generate(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048, alg, &k);\n#define PSA_ALG_ECDSA_BASE ((psa_algorithm_t) 0x06000600)\n#define PSA_X PSA_ALG_ECDSA(h)\n", []string{"c-mbedtls-ecc", "c-mbedtls-rsa"}, model.LevelCritical},
	{"mbedtls curve25519 setup", "agree.c", "c", "#include <mbedtls/ecdh.h>\nif (mbedtls_ecdh_setup(&ctx, MBEDTLS_ECP_DP_CURVE25519) != 0) return -1;\n", []string{"c-mbedtls-ecc"}, model.LevelCritical},
	{"windows cng through the project header", "seal.c", "c", "#include \"vault.h\"\nBCryptOpenAlgorithmProvider(&p, BCRYPT_RSA_ALGORITHM, NULL, 0);\nCryptCreateHash(prov, CALG_MD5, 0, 0, &h);\n", []string{"c-cng-classic", "c-capi-weak"}, ""},
	{"botan lms and xmss", "a.cpp", "c", "#include <botan/xmss.h>\nconst Botan::XMSS_PrivateKey key(Botan::XMSS_Parameters::XMSS_SHA2_10_256, rng);\nBotan::HSS_LMS_PrivateKey lms(rng, \"SHA-256,HW(20,8)\");\n", []string{"c-botan-xmss", "c-botan-lms"}, model.LevelOK},
	{"c++ using alias", "a.cpp", "c", "#include <botan/ed25519.h>\nusing ManifestKey = Botan::Ed25519_PrivateKey;\nconst ManifestKey key(rng);\n", []string{"c-botan-classic"}, model.LevelCritical},
	{"android key store keys", "Keys.kt", "java", "import android.security.keystore.KeyProperties\nimport java.security.KeyPairGenerator\nval g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, \"AndroidKeyStore\")\nval p = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, \"AndroidKeyStore\")\nval s = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES)\n", []string{"java-keypair-classic", "java-pq-below-cnsa2"}, ""},
	{"kotlin import alias", "A.kt", "java", "import java.security.KeyPairGenerator as Maker\nval g = Maker.getInstance(\"RSA\")\n", []string{"java-keypair-classic"}, model.LevelCritical},
	{"java static import", "A.java", "java", "import static java.security.KeyPairGenerator.getInstance;\nimport java.security.KeyPair;\nvar g = getInstance(\"EC\", \"BC\");\nvar h = other.getInstance(\"EC\");\n", []string{"java-keypair-classic"}, model.LevelCritical},
	{"java two static imports of one name say nothing", "A.java", "java", "import static java.security.KeyPairGenerator.getInstance;\nimport static com.acme.Maker.getInstance;\nvar g = getInstance(\"EC\");\n", nil, ""},
	{"csharp using alias", "A.cs", "csharp", "using Org.BouncyCastle.Crypto.Parameters;\nusing LetterSigner = Org.BouncyCastle.Crypto.Signers.Ed25519Signer;\nvar s = new LetterSigner();\n", []string{"cs-bouncycastle-classic"}, model.LevelCritical},
	{"js import and require aliases", "a.js", "javascript", "import {\n  createHash as digestOf,\n  randomBytes,\n} from 'node:crypto';\nimport { generateKeyPairSync as make } from 'node:crypto';\nconst { createHash: h2 } = require('crypto');\nconst a = digestOf('md5');\nconst b = make('rsa', { modulusLength: 2048 });\nconst c = h2('sha1');\n", []string{"js-node-weak-hash", "js-node-keypair-classic", "js-node-weak-hash"}, ""},
	{"python import list over lines", "a.py", "python", "from hashlib import (\n    md5 as h,  # old (format 1)\n    sha1 as s,\n)\na = h(b)\nc = s(b)\n", []string{"py-hashlib-md5", "py-hashlib-sha1"}, ""},
	{"python import list with a backslash", "a.py", "python", "from hashlib import md5 as h, \\\n    sha1 as s\na = s(b)\n", []string{"py-hashlib-sha1"}, ""},
	{"python import and use on one line", "a.py", "python", "import hashlib as hl; import os\na = hl.md5(b)\nimport hashlib as hx; c = hx.sha1(b)\n", []string{"py-hashlib-md5", "py-hashlib-sha1"}, ""},
	{"python getattr on an alias", "a.py", "python", "import hashlib as hl\na = getattr(hl, 'md5')(b)\n", []string{"py-hashlib-md5"}, ""},
	{"python names from cryptography modules", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\nfrom cryptography.hazmat.primitives.hashes import (\n    SHA1 as Old,\n    SHA384,\n)\nk = generate_private_key(public_exponent=65537, key_size=2048)\nd = Hash(Old())\ne = Hash(SHA384())\n", []string{"py-cryptography-rsa-keygen", "py-cryptography-weak-hash"}, ""},
	{"python same names from elsewhere", "a.py", "python", "import hashlib\nfrom .keys import generate_private_key\nfrom mylib import (\n    digest as h,\n)\nk = generate_private_key()\na = h(b)\n", nil, ""},
	{"properties disabled algorithms", "security.properties", "conf", "jdk.tls.disabledAlgorithms=RC4\nblocked.hash.algorithm=MD5\n", nil, ""},
	{"c own curve function and psa compare", "a.c", "c", "#include <openssl/ec.h>\n#include <psa/crypto.h>\nEC_GROUP *EC_GROUP_new_by_curve_name(int nid)\nif (alg == PSA_ALG_RSA_PKCS1V15_CRYPT) {\n", nil, ""},
	{"rust rsa with a key that is there", "a.rs", "rust", "use rsa::{\n    Pkcs1v15Encrypt, PrivateKey,\n};\nlet e = key.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, data)?;\n", []string{"rust-rsa"}, model.LevelCritical},
	{"py same name from two modules, one per function", "a.py", "python", "def a():\n    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\n    return generate_private_key(65537, 2048)\ndef b():\n    from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key\n    return generate_private_key(SECP256R1())\n", []string{"py-cryptography-rsa-keygen", "py-cryptography-ec-keygen"}, ""},
	{"py import in a docstring", "a.py", "python", "\"\"\"Example:\n    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\n\"\"\"\nfrom mylib import generate_private_key\nk = generate_private_key()\n", nil, ""},
	{"py later import takes the name over", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\nfrom mylib import generate_private_key\nk = generate_private_key()\n", nil, ""},
	{"py own functions with imported names", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric.ec import ECDSA\ndef ECDSA(x):\n    return x\ny = ECDSA(1)\n", nil, ""},
	{"py method named like an import", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\nclass K:\n    def generate_private_key(self):\n        return generate_private_key(65537, 3072)\n", []string{"py-cryptography-rsa-keygen"}, model.LevelCritical},
	{"py import behind try on one line", "a.py", "python", "try: import hashlib as hm\nexcept ImportError: hm = None\nx = hm.md5(b'')\n", []string{"py-hashlib-md5"}, ""},
	{"py import in try holds after it", "a.py", "python", "try:\n    import hashlib as hm\nexcept ImportError:\n    pass\nx = hm.md5(b'')\n", []string{"py-hashlib-md5"}, ""},
	{"openssl declarations", "a.h", "c", "#include <openssl/evp.h>\nint EVP_PKEY_CTX_set_dh_nid(EVP_PKEY_CTX *ctx, int nid);\nOPENSSL_EXPORT DSA *PEM_read_bio_DSAPrivateKey(BIO *bio, DSA **out,\nOPENSSL_EXPORT EC_GROUP *EC_GROUP_new_by_curve_name(int nid);\nint EVP_PKEY_CTX_set_dsa_paramgen_bits(\nenum class Set {\n  MlKem512 = CKP_ML_KEM_512,\n", nil, ""},
	{"mbedtls rsa compared", "a.c", "c", "#include <psa/crypto.h>\nswitch (alg) {\ncase PSA_ALG_RSA_PKCS1V15_CRYPT:\ncase PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256):\n}\nif (PSA_ALG_RSA_PKCS1V15_CRYPT == alg) {\n", nil, ""},
	{"gcloud and vault key names with numbers", "a.sh", "shell", "gcloud kms keys create app-1024 --default-algorithm=rsa-sign-pss-4096-sha512\nvault write -f transit/keys/rsa-1024-old type=rsa-4096\n", []string{"shell-gcloud-kms-classic", "shell-vault-transit-classic"}, model.LevelCritical},
	{"js type casts are no aliases", "a.ts", "javascript", "import { createHash } from 'crypto';\nconst x = value as Digest;\nconst d = Digest('md5');\n", nil, ""},
	{"js slh-dsa", "a.js", "javascript", "import { generateKeyPairSync } from 'node:crypto';\nconst k = generateKeyPairSync('slh-dsa-sha2-128s');\n", []string{"js-node-slh-dsa"}, model.LevelMedium},
	{"js own publicEncrypt method", "a.js", "javascript", "const crypto = require('crypto');\nclass V {\n  publicEncrypt(data) {\n    return this.vault.publicEncrypt(data);\n  }\n}\n", nil, ""},
	{"python liboqs falcon and sphincs", "a.py", "python", "import oqs\nwith oqs.Signature(\"Falcon-1024\") as s:\n    pass\nt = oqs.Signature(\"SPHINCS+-SHA2-128s-simple\")\n", []string{"py-liboqs-falcon", "py-liboqs-slh-dsa"}, model.LevelMedium},
	{"rust fips204 cnsa", "main.rs", "rust", "use fips204::ml_dsa_87;\nlet (pk, sk) = ml_dsa_87::try_keygen()?;\n", []string{"rust-fips-pq-cnsa2"}, model.LevelOK},
	{"zig std crypto", "a.zig", "zig", "const std = @import(\"std\");\nconst X25519 = std.crypto.dh.X25519;\nconst Key = std.crypto.sign.Ed25519.KeyPair;\nconst H = std.crypto.hash.Md5;\nconst K = std.crypto.kem.ml_kem.MLKem768;\nconst S = std.crypto.sign.mldsa.MLDSA87;\n// const Old = std.crypto.hash.Sha1;\nconst ok = std.crypto.hash.sha2.Sha256;\n", []string{"zig-std-classic", "zig-std-classic", "zig-std-weak-hash", "zig-std-pq-below-cnsa2", "zig-std-pq-cnsa2"}, ""},
	{"java rsa pkcs1", "A.java", "java", "import javax.crypto.Cipher;\nCipher c = Cipher.getInstance(\"RSA/ECB/PKCS1Padding\");\n", []string{"java-cipher-rsa"}, model.LevelCritical},
	{"java x9.31 signature", "A.java", "java", "import java.security.Signature;\nSignature s = Signature.getInstance(\"SHA256withRSA/X9.31\", \"BC\");\n", []string{"java-signature-classic"}, model.LevelCritical},
	{"java bc pkcs1 encoding", "A.java", "java", "import org.bouncycastle.crypto.encodings.PKCS1Encoding;\nAsymmetricBlockCipher c = new PKCS1Encoding(engine);\n", []string{"java-bouncycastle-classic"}, model.LevelCritical},
	{"python seed is not broken", "a.py", "python", "from cryptography.hazmat.decrepit.ciphers import algorithms\nc = algorithms.SEED(key)\n", []string{"py-cryptography-weak-cipher"}, model.LevelInfo},
	{"js noble hybrid kem", "a.ts", "javascript", "import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';\nconst k = ml_kem768_x25519.keygen();\n", []string{"js-noble-pq-below-cnsa2"}, model.LevelMedium},
	{"js default min version", "a.js", "javascript", "const tls = require('tls');\ntls.DEFAULT_MIN_VERSION = 'TLSv1';\n", []string{"js-node-tls-old"}, model.LevelHigh},
	{"rust renamed crate", "a.rs", "rust", "use ring as r;\nlet k = r::signature::RsaKeyPair::from_pkcs8(der)?;\n", []string{"rust-ring-rsa"}, model.LevelCritical},
	{"rust renamed crate path", "a.rs", "rust", "use p256 as curve;\nlet k = curve::ecdsa::SigningKey::random(&mut rng);\n", []string{"rust-ecc"}, model.LevelCritical},
	{"rust renamed crate nested name", "a.rs", "rust", "use ring as r;\nlet k = my::r::thing();\nlet x = 5 as u8;\n", nil, ""},
	{"rust vodozemac olm", "olm.rs", "rust", "use vodozemac::{olm::Account, Curve25519PublicKey};\nlet account = Account::new();\n", []string{"rust-vodozemac-x25519"}, model.LevelCritical},
	{"rust vodozemac megolm only", "group.rs", "rust", "use vodozemac::megolm::{GroupSession, InboundGroupSession};\nlet s = GroupSession::new(Default::default());\n", nil, ""},
	{"rust vodozemac signature", "sig.rs", "rust", "use vodozemac::Ed25519Signature;\nfn check(s: &[u8]) {}\n", []string{"rust-vodozemac-ed25519"}, model.LevelCritical},
	{"go libp2p noise only", "p2p.go", "go", "import (\n\t\"github.com/libp2p/go-libp2p\"\n\t\"github.com/libp2p/go-libp2p/p2p/security/noise\"\n)\n\nopts := []libp2p.Option{libp2p.Security(noise.ID, noise.New)}\n", []string{"go-libp2p-noise"}, model.LevelCritical},
	{"go libp2p noise before tls", "transport.go", "go", "import (\n\tnoise \"github.com/libp2p/go-libp2p/p2p/security/noise\"\n\ttls \"github.com/libp2p/go-libp2p/p2p/security/tls\"\n)\n\nif preferTLS {\n\topts = append(opts, libp2p.ChainOptions(libp2p.Security(tls.ID, tls.New), libp2p.Security(noise.ID, noise.New)))\n} else {\n\topts = append(opts, libp2p.ChainOptions(libp2p.Security(noise.ID, noise.New), libp2p.Security(tls.ID, tls.New)))\n}\n", []string{"go-libp2p-noise-first"}, model.LevelCritical},
	{"go libp2p tls first and noise on its own line", "sec.go", "go", "import (\n\t\"github.com/libp2p/go-libp2p/p2p/security/noise\"\n\tlibp2ptls \"github.com/libp2p/go-libp2p/p2p/security/tls\"\n)\n\nopts := libp2p.ChainOptions(\n\tlibp2p.Security(libp2ptls.ID, libp2ptls.New),\n\tlibp2p.Security(noise.ID, noise.New),\n)\n", nil, ""},
	{"rust libp2p noise only", "main.rs", "rust", "use libp2p::{noise, tcp, yamux};\nlet swarm = libp2p::SwarmBuilder::with_new_identity()\n    .with_tokio()\n    .with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default)?;\n", []string{"rust-libp2p-noise"}, model.LevelCritical},
	{"rust libp2p noise before tls", "main.rs", "rust", "use libp2p::{noise, tcp, tls, yamux};\nlet b = b.with_tcp(tcp::Config::default(), (libp2p::noise::Config::new, libp2p::tls::Config::new), yamux::Config::default)?;\n", []string{"rust-libp2p-noise-first"}, model.LevelCritical},
	{"rust libp2p tls first", "main.rs", "rust", "use libp2p::{noise, tcp, tls, yamux};\nlet b = b.with_tcp(tcp::Config::default(), (tls::Config::new, noise::Config::new), yamux::Config::default)?;\n", nil, ""},
	{"js libp2p noise only", "node.ts", "javascript", "import { noise } from '@chainsafe/libp2p-noise'\nconst node = await createLibp2p({\n  connectionEncrypters: [\n    noise()\n  ]\n})\n", []string{"js-libp2p-noise"}, model.LevelCritical},
	{"js libp2p noise before tls", "node.js", "javascript", "import { noise } from '@chainsafe/libp2p-noise'\nimport { tls } from '@libp2p/tls'\nconst node = await createLibp2p({ connectionEncrypters: [noise(), tls()] })\n", []string{"js-libp2p-noise-first"}, model.LevelCritical},
	{"js libp2p tls first", "node.js", "javascript", "import { noise } from '@chainsafe/libp2p-noise'\nimport { tls } from '@libp2p/tls'\nconst node = await createLibp2p({ connectionEncrypters: [tls(), noise()] })\n", nil, ""},
	{"dart jwt rs256", "a.dart", "dart", "import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';\nfinal t = jwt.sign(key, algorithm: JWTAlgorithm.RS256);\nfinal h = jwt.sign(SecretKey('s'), algorithm: JWTAlgorithm.HS512);\n", []string{"dart-jwt-classic-alg"}, model.LevelCritical},
	{"dart salt from Random", "a.dart", "dart", "import 'dart:math';\nfinal salt = List<int>.generate(16, (_) => Random().nextInt(256));\nfinal nonce = List<int>.generate(16, (_) => Random.secure().nextInt(256));\n", []string{"dart-insecure-random-nonce"}, model.LevelInfo},
	{"dart secure random and plain ids", "a.dart", "dart", "import 'dart:math';\nfinal token = List<int>.generate(32, (_) => Random.secure().nextInt(256));\nfinal pick = Random().nextInt(10);\nfinal tokenLength = Random().nextInt(8);\n", nil, ""},
	{"dart cryptography classic", "a.dart", "dart", "import 'package:cryptography/cryptography.dart';\nfinal algo = Ed25519();\nfinal ec = Ecdsa.p256(Sha256());\nfinal rsa = RsaPss(Sha256());\nfinal h = Hmac.sha1();\nfinal ok = AesGcm.with256bits();\n", []string{"dart-ec-ecx", "dart-ec-ecx", "dart-rsa", "dart-weak-hash"}, ""},
	{"dart webcrypto", "a.dart", "dart", "import 'package:webcrypto/webcrypto.dart';\nfinal k = await RsaPssPrivateKey.generateKey(4096, BigInt.from(65537), Hash.sha256);\nfinal e = await EcdhPrivateKey.generateKey(EllipticCurve.p384);\nfinal d = await Hash.sha1.digestBytes(data);\n", []string{"dart-rsa", "dart-ec-ecx", "dart-weak-hash"}, ""},
	{"dart encrypt rsa and aes", "a.dart", "dart", "import 'package:encrypt/encrypt.dart';\nfinal e = Encrypter(RSA(publicKey: pub, privateKey: priv));\nfinal a = Encrypter(AES(key, mode: AESMode.gcm));\n", []string{"dart-rsa"}, model.LevelCritical},
	{"dart pointycastle registry names", "a.dart", "dart", "import 'package:pointycastle/pointycastle.dart';\nfinal s = Signer('SHA-256/RSA');\nfinal d = Digest('SHA-1');\nfinal c = BlockCipher('DESede/CBC');\nfinal ok = Digest('SHA-512');\nfinal ec = Signer('SHA-256/ECDSA');\n", []string{"dart-rsa", "dart-weak-hash", "dart-weak-cipher", "dart-ec-ecx"}, ""},
	{"dart factory definitions and comments", "a.dart", "dart", "import 'package:cryptography/cryptography.dart';\n  factory Ecdsa.p256(HashAlgorithm h) {\n  factory Sha1() => Cryptography.instance.sha1();\n/// final algo = Ed25519();\n/*\nfinal x = X25519();\n*/\n", nil, ""},
	{"dart no import no finding", "a.dart", "dart", "final digest = md5.convert(bytes);\nfinal k = RSAKeyGenerator();\n", nil, ""},
	{"dart ed25519_edwards", "a.dart", "dart", "import 'package:ed25519_edwards/ed25519_edwards.dart';\nfinal kp = generateKey();\nfinal other = keys.generateKey();\n", []string{"dart-ec-ecx"}, model.LevelCritical},
	{"rabbitmq conf tls 1.1", "rabbitmq.conf", "conf", "ssl_options.versions.1 = tlsv1.2\nssl_options.versions.2 = tlsv1.1\nmanagement.ssl.versions.1 = tlsv1.3\n# ssl_options.versions.3 = tlsv1\n", []string{"conf-erlang-apps-tls-old"}, model.LevelHigh},
	{"emqx hocon tls 1.1", "emqx.conf", "conf", "listeners.ssl.default {\n  ssl_options.versions = [\"tlsv1.3\", \"tlsv1.2\", \"tlsv1.1\"]\n}\nlisteners.wss.default.ssl_options.versions = [\"tlsv1.3\", \"tlsv1.2\"]\ndtls.versions = [\"dtlsv1.2\", \"dtlsv1\"]\n", []string{"conf-erlang-apps-tls-old"}, model.LevelHigh},
	{"erlang sha1 password", "a.erl", "erlang", "Hash = crypto:hash(sha, <<ClearPassword/binary, Salt/binary>>),\n", []string{"erlang-weak-password-hash"}, model.LevelHigh},
	{"erlang pq below", "a.erl", "erlang", "{Pub, _} = crypto:generate_key(mlkem768, []),\n", []string{"erlang-pq-below-cnsa2"}, model.LevelMedium},
	{"erlang mldsa87", "a.erl", "erlang", "Sig = crypto:sign(mldsa87, none, Msg, Key),\n", []string{"erlang-pq-cnsa2"}, model.LevelOK},
	{"erlang salt rand", "a.erl", "erlang", "Salt = rand:bytes(16),\n", []string{"erlang-insecure-random-nonce"}, model.LevelInfo},
	{"elixir nonce enum random", "a.ex", "erlang", "nonce = Enum.random(1..1000)\n", []string{"erlang-insecure-random-nonce"}, model.LevelInfo},
	{"lua salt math.random", "a.lua", "lua", "local salt = math.random(1, 1e9)\n", []string{"lua-insecure-random-nonce"}, model.LevelInfo},
	{"lua strong random and sandbox name list", "a.lua", "lua", "local token = resty_random.bytes(32)\nlocal names = [[\nngx.md5   ngx.sha1_bin   ngx.now\n]]\n--[==[\nlocal k = ngx.md5(x)\n]==]\n", nil, ""},
	{"lua md5 alias with comment", "a.lua", "lua", "local md5 = ngx.md5 -- cache key\n", []string{"lua-weak-hash"}, model.LevelHigh},
	{"erlang strong rand", "a.erl", "erlang", "Token = crypto:strong_rand_bytes(32),\nSalt = p1_rand:bytes(16),\n", nil, ""},
	{"erlang sha256 and hmac sha1", "a.erl", "erlang", "H = crypto:hash(sha256, D),\nM = crypto:mac(hmac, sha, K, D),\nC = crypto:hash_init(sha512),\n", nil, ""},
	{"erlang hash_init md5", "a.erl", "erlang", "Ctx = crypto:hash_init(md5),\n", []string{"erlang-weak-hash"}, model.LevelHigh},
	{"erlang tls 1.3 only and 1.3 first", "a.erl", "erlang", "A = [{versions, ['tlsv1.3']}],\nB = [{versions, ['tlsv1.3', 'tlsv1.2']}],\n", nil, ""},
	{"elixir tls 1.3 list", "a.ex", "erlang", "opts = [versions: [:\"tlsv1.3\", :\"tlsv1.2\"]]\n", nil, ""},
	{"elixir tls 1.1", "a.ex", "erlang", "opts = [versions: [:\"tlsv1.1\", :\"tlsv1.2\", :\"tlsv1.3\"]]\n", []string{"erlang-tls-old"}, model.LevelHigh},
	{"erlang groups with mlkem", "a.erl", "erlang", "ssl:connect(H, P, [{supported_groups, [x25519mlkem768, x25519]}]),\n", []string{"erlang-pq-below-cnsa2"}, ""},
	{"elixir map and comment lines", "a.ex", "erlang", "# crypto: :crypto.hash(:md5, x)\n%{alg: :crypto.hash(:sha256, x)}\n", nil, ""},
	{"erlang comment and record", "a.erl", "erlang", "%% erlang:md5(X)\n#state{hash = crypto:hash(sha384, X)}\n", nil, ""},
	{"erlang crypto sign rsa", "a.erl", "erlang", "S = crypto:sign(rsa, sha256, Msg, Key),\n", []string{"erlang-rsa"}, model.LevelCritical},
	{"erlang jose generate ec", "a.erl", "erlang", "JWK = jose_jwk:generate_key({ec, <<\"P-256\">>}),\n", []string{"erlang-jwt-classic-alg"}, model.LevelCritical},
	{"erlang jwt alg binary", "a.erl", "erlang", "-define(ALGS, [<<\"HS256\">>, <<\"ES256\">>]).\n%% uses jwt\n", []string{"erlang-jwt-classic-alg"}, model.LevelCritical},
	{"haproxy small dh", "haproxy.cfg", "conf", "global\n    tune.ssl.default-dh-param 1024\n    tune.ssl.default-dh-param 2048\n", []string{"conf-tls-dh-param-small"}, model.LevelHigh},
	{"spring properties tls 1.1", "application.properties", "conf", "server.ssl.enabled-protocols=TLSv1.1,TLSv1.2\nserver.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n", []string{"conf-spring-tls-old"}, model.LevelHigh},
	{"spring yaml tls 1.1", "application.yml", "k8s", "server:\n  ssl:\n    enabled-protocols: TLSv1.1,TLSv1.2\n---\nserver:\n  ssl:\n    enabled-protocols: [TLSv1.2, TLSv1.3]\n", []string{"k8s-spring-tls-old"}, model.LevelHigh},
	{"ps selfsigned continued ec", "cert.ps1", "shell", "$c = New-SelfSignedCertificate `\n    -DnsName x.test `\n    -KeyAlgorithm ECDSA_nistP384\n", []string{"shell-ps-selfsigned-ec"}, ""},
	{"ps selfsigned continued rsa", "cert.ps1", "shell", "$c = New-SelfSignedCertificate `\n    -DnsName x.test `\n    -CertStoreLocation Cert:\\LocalMachine\\My\n", []string{"shell-ps-selfsigned-rsa"}, ""},
	{"openssl req continued", "gen.sh", "shell", "openssl req -x509 -nodes \\\n  -newkey rsa:4096 \\\n  -keyout k.pem -out c.pem\n", []string{"shell-openssl-rsa"}, ""},
	{"dockerfile ssh-keygen continued", "Dockerfile", "shell", "RUN apt-get update \\\n && openssl genrsa \\\n      -out /k.pem 1024\n", []string{"shell-openssl-rsa"}, model.LevelHigh},
	{"tf tls rsa", "main.tf", "terraform", "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n  rsa_bits  = 4096\n}\n", []string{"tf-tls-private-key-rsa"}, model.LevelCritical},
	{"tf tls ec", "main.tf", "terraform", "resource \"tls_private_key\" \"a\" {\n  algorithm   = \"ECDSA\"\n  ecdsa_curve = \"P384\"\n}\nresource \"tls_private_key\" \"b\" {\n  algorithm = \"ED25519\"\n}\n", []string{"tf-tls-private-key-ec", "tf-tls-private-key-ec"}, ""},
	{"tf algorithm other resource", "main.tf", "terraform", "resource \"aws_iam_x\" \"a\" {\n  algorithm = \"RSA\"\n}\n", nil, ""},
	{"tf kms", "kms.tf", "terraform", "resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \"RSA_3072\"\n}\nresource \"aws_kms_key\" \"b\" {\n  customer_master_key_spec = \"ECC_SECG_P256K1\"\n}\nresource \"aws_kms_key\" \"c\" {\n  customer_master_key_spec = \"ML_DSA_65\"\n}\nresource \"aws_kms_key\" \"d\" {\n  customer_master_key_spec = \"ML_DSA_87\"\n}\nresource \"aws_kms_key\" \"e\" {\n  customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\n}\n", []string{"tf-aws-kms-rsa", "tf-aws-kms-ecc", "tf-aws-kms-mldsa-below-cnsa2"}, model.LevelCritical},
	{"tf acm", "acm.tf", "terraform", "resource \"aws_acm_certificate\" \"a\" {\n  domain_name   = \"x.test\"\n  key_algorithm = \"EC_secp384r1\"\n}\n", []string{"tf-aws-acm-classic-key"}, ""},
	{"tf gcp kms", "kms.tf", "terraform", "resource \"google_kms_crypto_key\" \"a\" {\n  version_template {\n    algorithm = \"RSA_SIGN_PKCS1_4096_SHA256\"\n  }\n}\nresource \"google_kms_crypto_key\" \"b\" {\n  version_template {\n    algorithm = \"EC_SIGN_P384_SHA384\"\n  }\n}\nresource \"google_kms_crypto_key\" \"c\" {\n  version_template {\n    algorithm = \"KEM_XWING\"\n  }\n}\nresource \"google_kms_crypto_key\" \"d\" {\n  version_template {\n    algorithm = \"PQ_SIGN_ML_DSA_87\"\n  }\n}\n", []string{"tf-gcp-kms-rsa", "tf-gcp-kms-ecc", "tf-gcp-kms-pq-below-cnsa2"}, ""},
	{"tf azure", "kv.tf", "terraform", "resource \"azurerm_key_vault_key\" \"a\" {\n  key_type = \"RSA-HSM\"\n  key_size = 2048\n}\nresource \"azurerm_key_vault_key\" \"b\" {\n  key_type = \"EC\"\n  curve    = \"P-256\"\n}\n", []string{"tf-azure-key-vault-rsa", "tf-azure-key-vault-ec"}, ""},
	{"tf elb", "lb.tf", "terraform", "resource \"aws_lb_listener\" \"a\" {\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\nresource \"aws_lb_listener\" \"b\" {\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n}\nresource \"aws_lb_listener\" \"c\" {\n  ssl_policy = var.policy\n}\n", []string{"tf-aws-elb-policy-no-pq"}, model.LevelCritical},
	{"tf comment", "lb.tf", "terraform", "resource \"aws_lb_listener\" \"a\" {\n  # ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n", nil, ""},
	{"sol ecrecover", "Vault.sol", "solidity", "pragma solidity ^0.8.20;\ncontract V {\n  function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {\n    return ecrecover(h, v, r, s);\n  }\n}\n", []string{"sol-ecdsa-secp256k1"}, model.LevelCritical},
	{"sol oz", "Permit.sol", "solidity", "import {ECDSA} from \"@openzeppelin/contracts/utils/cryptography/ECDSA.sol\";\naddress signer = ECDSA.recover(digest, sig);\n(address a, , ) = ECDSA.tryRecover(digest, sig);\nbool ok = SignatureChecker.isValidSignatureNow(owner, digest, sig);\nbool p = P256.verify(h, r, s, qx, qy);\n", []string{"sol-ecdsa-secp256k1", "sol-ecdsa-secp256k1", "sol-ecdsa-secp256k1", "sol-ecdsa-p256"}, ""},
	{"sol comment", "V.sol", "solidity", "// we used to call ecrecover(h, v, r, s) here\n", nil, ""},
	{"ps selfsigned", "make-cert.ps1", "shell", "$c = New-SelfSignedCertificate -DnsName x.test -CertStoreLocation Cert:\\LocalMachine\\My -KeyLength 2048\n$d = New-SelfSignedCertificate -DnsName y.test -KeyAlgorithm ECDSA_nistP384\n", []string{"shell-ps-selfsigned-rsa", "shell-ps-selfsigned-ec"}, model.LevelCritical},
	{"ps dotnet", "keys.ps1", "shell", "$rsa = [System.Security.Cryptography.RSA]::Create(3072)\n$old = New-Object System.Security.Cryptography.RSACryptoServiceProvider(1024)\n$ec = [System.Security.Cryptography.ECDsa]::Create()\n$aes = [System.Security.Cryptography.Aes]::Create()\n", []string{"shell-ps-dotnet-rsa", "shell-ps-dotnet-rsa", "shell-ps-dotnet-ec"}, ""},
	{"ps random", "setup.ps1", "shell", "$apiKey = -join ((65..90) | Get-Random -Count 32 | ForEach-Object {[char]$_})\n$delay = Get-Random -Minimum 1 -Maximum 5\n", []string{"shell-ps-insecure-random-secret"}, model.LevelHigh},
	{"ps openssl", "build.ps1", "shell", "openssl genrsa -out key.pem 2048\n", []string{"shell-openssl-rsa"}, ""},
	{"wg peer no psk", "wg0.conf", "conf", "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nAllowedIPs = 10.0.0.0/24\n", []string{"conf-wireguard-no-psk"}, model.LevelCritical},
	{"wg peer psk", "wg0.conf", "conf", "[Peer]\nPublicKey = y\nPresharedKey = z\nAllowedIPs = 10.0.0.0/24\n", nil, ""},
	{"openvpn old", "client.ovpn", "conf", "tls-version-min 1.0\ntls-version-max 1.2\ncipher BF-CBC\nauth SHA1\n", []string{"conf-openvpn-old-tls", "conf-openvpn-tls12-cap", "conf-openvpn-weak-cipher", "conf-openvpn-weak-auth"}, ""},
	{"openvpn good", "server.conf", "conf", "tls-version-min 1.2\ndata-ciphers AES-256-GCM:AES-128-GCM\nauth SHA384\n", nil, ""},
	{"openvpn data ciphers bf", "server.conf", "conf", "data-ciphers AES-256-GCM:BF-CBC\n", []string{"conf-openvpn-weak-cipher"}, ""},
	{"openvpn tls groups", "server.conf", "conf", "tls-groups X25519:secp384r1\n", []string{"conf-groups-no-pq"}, ""},
	{"openvpn tls groups pq", "server.conf", "conf", "tls-groups X25519MLKEM768:X25519\n", []string{"conf-groups-pq-below-cnsa2"}, ""},
	{"strongswan weak", "ipsec.conf", "conf", "conn x\n  ike=aes128-sha1-modp1024!\n  esp=aes128-sha1!\n", []string{"conf-ipsec-weak", "conf-ipsec-sha1", "conf-ipsec-ike-no-pq", "conf-ipsec-sha1"}, ""},
	{"libreswan addke", "ipsec.conf", "conf", "  ike=aes128-sha2-dh31;addke1=ml_kem_768\n", nil, ""},
	{"c secret offset", "a.c", "c", "#include <stdlib.h>\n.secret_offset = now ? random() % now : 0,\n", nil, ""},
	{"swanctl classic", "swanctl.conf", "conf", "  proposals = aes256gcm16-prfsha384-ecp384\n", []string{"conf-ipsec-ike-no-pq"}, ""},
	{"swanctl mlkem", "swanctl.conf", "conf", "  proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024\n", nil, ""},
	{"libreswan dh", "ipsec.conf", "conf", "  ike=aes_gcm256-sha2_384;dh20\n", []string{"conf-ipsec-ike-no-pq"}, ""},
	{"krb5 weak", "krb5.conf", "conf", "[libdefaults]\n  allow_weak_crypto = true\n  default_tkt_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac\n  permitted_enctypes = des3-cbc-sha1 aes256-cts\n", []string{"conf-krb5-allow-weak", "conf-krb5-weak-enctype", "conf-krb5-weak-enctype"}, ""},
	{"krb5 good", "krb5.conf", "conf", "[libdefaults]\n  allow_weak_crypto = false\n  permitted_enctypes = aes256-cts-hmac-sha384-192 aes256-cts-hmac-sha1-96\n", nil, ""},
	{"java security old tls", "java.security", "conf", "jdk.tls.client.protocols=TLSv1,TLSv1.2\ncrypto.policy=limited\n", []string{"conf-java-old-tls", "conf-java-limited-crypto-policy"}, ""},
	{"java tls12 only", "app.properties", "conf", "https.protocols=TLSv1.2\njdk.tls.namedGroups=x25519,secp256r1\n", []string{"conf-java-tls12-cap", "conf-java-named-groups-no-pq"}, ""},
	{"java tls good", "app.properties", "conf", "https.protocols=TLSv1.3,TLSv1.2\njdk.tls.namedGroups=X25519MLKEM768,x25519\n", nil, ""},
	{"postgres weak", "postgresql.conf", "conf", "ssl_min_protocol_version = 'TLSv1'\nssl_max_protocol_version = 'TLSv1.2'\npassword_encryption = md5\nssl_ecdh_curve = 'prime256v1'\n", []string{"conf-postgres-old-tls", "conf-postgres-tls12-cap", "conf-postgres-md5-password", "conf-groups-no-pq"}, ""},
	{"postgres good", "postgresql.conf", "conf", "ssl_min_protocol_version = 'TLSv1.2'\npassword_encryption = 'scram-sha-256'\nssl_groups = 'X25519MLKEM768:X25519'\n#password_encryption = md5\n", []string{"conf-groups-pq-below-cnsa2"}, ""},
	{"pg hba md5", "pg_hba.conf", "conf", "local   all  all                 md5\nhost    all  all  10.0.0.0/8     scram-sha-256\nhost    all  all  127.0.0.1 255.255.255.255  md5\n", []string{"conf-postgres-md5-password", "conf-postgres-md5-password"}, ""},
	{"dotnet machinekey", "Web.config", "conf", "<system.web>\n  <machineKey validationKey=\"AB\" decryptionKey=\"CD\" validation=\"SHA1\" decryption=\"3DES\" />\n</system.web>\n", []string{"conf-dotnet-machinekey-weak"}, ""},
	{"dotnet wcf suites", "App.config", "conf", "<security algorithmSuite=\"TripleDes\" />\n<security algorithmSuite=\"Basic128\" />\n<security algorithmSuite=\"Basic256Sha256\" />\n", []string{"conf-dotnet-wcf-3des-suite", "conf-dotnet-wcf-aes128-suite"}, ""},
	{"dotnet tls switch", "MyApp.exe.config", "conf", "<AppContextSwitchOverrides value=\"Switch.System.Net.DontEnableSchUseStrongCrypto=true\" />\n", []string{"conf-dotnet-weak-tls-switch"}, ""},
	{"py random token", "a.py", "python", "import random\ntoken = ''.join(random.choice(chars) for _ in range(32))\n", []string{"py-insecure-random-secret"}, model.LevelHigh},
	{"py random api key attr", "a.py", "python", "import random\nself.api_key = random.getrandbits(128)\n", []string{"py-insecure-random-secret"}, ""},
	{"py random iv annotated", "a.py", "python", "import random\niv: bytes = random.randbytes(16)\n", []string{"py-insecure-random-secret"}, ""},
	{"py random numpy salt", "a.py", "python", "import numpy as np\nsalt = np.random.bytes(16)\n", []string{"py-insecure-random-nonce"}, ""},
	{"py random survey nonce", "a.py", "python", "import random\nnonce = random.randint(0, 2**32-1)\n", []string{"py-insecure-random-nonce"}, ""},
	{"py trezor crypto random", "a.py", "python", "from trezor.crypto import random\nsecret = random.bytes(32)\n", nil, ""},
	{"py trezor crypto random in a list", "a.py", "python", "from trezor.crypto import elligator2, random\n\nclass C:\n    def f(self):\n        self.trezor_private_key = random.bytes(32)\n", nil, ""},
	{"py random imported in a function", "a.py", "python", "def f():\n    import random\n    api_key = ''.join(random.choices('abc', k=32))\n", []string{"py-insecure-random-secret"}, ""},
	{"py from random import", "a.py", "python", "from random import choice\nimport random\ntoken = random.choice(words)\n", []string{"py-insecure-random-secret"}, ""},
	{"js random salt note", "a.ts", "javascript", "const d = { salt: `0x${Math.random().toString(16).slice(2, 10)}` };\n", []string{"js-insecure-random-nonce"}, ""},
	{"java random nonce note", "A.java", "java", "long nonce = new Random().nextLong();\n", []string{"java-insecure-random-nonce"}, ""},
	{"cs random salt note", "A.cs", "csharp", "var salt = new byte[16];\nnew Random().NextBytes(salt);\n", []string{"cs-insecure-random-nonce"}, ""},
	{"go random nonce note", "a.go", "go", "import \"math/rand\"\nvar nonce = rand.Uint64()\n", []string{"go-insecure-random-nonce"}, ""},
	{"php rand nonce note", "a.php", "php", "<?php\n$scrape_nonce = (string) rand();\n", []string{"php-insecure-random-nonce"}, ""},
	{"ruby rand token spaced", "a.rb", "ruby", "token = rand(36**32).to_s(36)\n", []string{"ruby-insecure-random-secret"}, ""},
	{"ruby random rand method not kernel", "a.rb", "ruby", "token = SecureRandom.rand(10)\n", nil, ""},
	{"ruby rand salt note", "a.rb", "ruby", "salt = rand(1000000).to_s\n", []string{"ruby-insecure-random-nonce"}, ""},
	{"c rand salt note", "a.c", "c", "const unsigned salt = rand();\n", []string{"c-insecure-random-nonce"}, ""},
	{"c gcrypt own enum", "gcrypt.h", "c", "/* gcrypt.h */\nenum gcry_md_algos {\n    GCRY_MD_MD5     = 1,\n    GCRY_PK_RSA   = 1,      /* RSA */\n    GCRY_CIPHER_DES         = 302,  /* single DES */\n  };\n", nil, ""},
	{"c gcrypt md5 use", "a.c", "c", "#include <gcrypt.h>\ngcry_md_open(&h, GCRY_MD_MD5, 0);\n", []string{"c-gcrypt-weak-hash"}, model.LevelHigh},
	{"c secp256k1 internal point math", "ecc.cpp", "c", "#include \"secp256k1/src/group.h\"\nsecp256k1_gej_add_ge_var(&r, &a, &b, nullptr);\n", []string{"c-secp256k1"}, model.LevelCritical},
	{"c openssl own declarations", "evp.h", "c", "#include <openssl/evp.h>\nOPENSSL_EXPORT const EVP_MD *EVP_md5(void);\nconst EVP_CIPHER *EVP_des_ede3(void)\nOPENSSL_EXPORT void DES_ede3_cbc_encrypt(const uint8_t *in,\nint MD5_Init(MD5_CTX *c)\n", nil, ""},
	{"c openssl md5 call", "a.c", "c", "#include <openssl/evp.h>\nconst EVP_MD *md = EVP_md5();\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c openssl int result of a call", "a.c", "c", "#include <openssl/md5.h>\nint r = MD5_Init(&c);\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c md5 under #if 0", "a.c", "c", "#include <openssl/evp.h>\n#if 0\nconst EVP_MD *md = EVP_md5();\n#endif\n", nil, ""},
	{"c md5 under nested #if 0", "a.c", "c", "#include <openssl/evp.h>\n#if 0 /* old */\n#ifdef HAVE_MD5\nconst EVP_MD *md = EVP_md5();\n#endif\n#else\nint x = 1;\n#endif\n", nil, ""},
	{"c md5 in the #else of #if 0", "a.c", "c", "#include <openssl/evp.h>\n#if 0\nint x = 1;\n#else\nconst EVP_MD *md = EVP_md5();\n#endif\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c md5 in the #else of #if 1", "a.c", "c", "#include <openssl/evp.h>\n#if (1)\nint x = 1;\n#else\nconst EVP_MD *md = EVP_md5();\n#endif\n", nil, ""},
	{"c md5 after #if 0 ends", "a.c", "c", "#include <openssl/evp.h>\n#if 0\nint x = 1;\n#endif\nconst EVP_MD *md = EVP_md5();\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c md5 under a build switch", "a.c", "c", "#include <openssl/evp.h>\n#ifdef LEGACY\nconst EVP_MD *md = EVP_md5();\n#endif\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"cs hash comparison", "A.cs", "csharp", "using System.Security.Cryptography;\nif (hashAlgorithm != HashAlgorithmName.SHA1) { throw new X(); }\n", nil, ""},
	{"cs sha1 for a signature", "A.cs", "csharp", "using System.Security.Cryptography;\nrsa.SignData(d, HashAlgorithmName.SHA1, p);\n", []string{"cs-weak-hash"}, model.LevelHigh},
	{"shell random nonce note", "a.sh", "shell", "NONCE=$RANDOM$RANDOM\n", []string{"shell-insecure-random-nonce"}, ""},
	{"py random dice", "a.py", "python", "import random\ndice = random.randint(1, 6)\n", nil, ""},
	{"py random key length", "a.py", "python", "import random\nkey_len = random.randint(16, 32)\n", nil, ""},
	{"py random monkey", "a.py", "python", "import random\nmonkey = random.choice(zoo)\nkeyboard_layout = random.choice(layouts)\nprivate = random.random()\n", nil, ""},
	{"py random system", "a.py", "python", "import random\ntoken = random.SystemRandom().choice(chars)\n", nil, ""},
	{"py random compare", "a.py", "python", "import random\nif key == random.random():\n    pass\n", nil, ""},
	{"js math random token", "a.js", "javascript", "const sessionToken = Math.random().toString(36).slice(2);\n", []string{"js-insecure-random-secret"}, ""},
	{"js math random object", "a.ts", "javascript", "const opts = { apiKey: Math.random() };\n", []string{"js-insecure-random-secret"}, ""},
	{"js math random delay", "a.js", "javascript", "const delay = Math.random() * 1000;\nconst id = 'x' + Math.random();\n", nil, ""},
	{"java random string token", "A.java", "java", "String resetToken = RandomStringUtils.randomAlphanumeric(32);\n", []string{"java-insecure-random-secret"}, ""},
	{"java new random iv", "A.java", "java", "byte[] iv = new byte[16];\nnew Random().nextBytes(iv);\n", []string{"java-insecure-random-secret"}, ""},
	{"java random wipe of a secret", "A.java", "java", "for (int i = 0; i < n; i++) {\n    this.secretArray[i] = (char) ThreadLocalRandom.current().nextInt();\n}\n", nil, ""},
	{"java random field salt", "A.java", "java", "import java.util.Random;\nprivate final Random rnd = new Random();\nrnd.nextBytes(salt);\n", nil, ""},
	{"java secure random salt", "A.java", "java", "import java.security.SecureRandom;\nSecureRandom random = new SecureRandom();\nrandom.nextBytes(salt);\nString code = String.valueOf(new Random().nextInt(6));\n", nil, ""},
	{"cs random key", "a.cs", "csharp", "var rng = new Random();\nrng.NextBytes(aesKey);\n", []string{"cs-insecure-random-secret"}, model.LevelHigh},
	{"cs random token", "a.cs", "csharp", "string token = new Random().Next().ToString();\n", []string{"cs-insecure-random-secret"}, ""},
	{"cs random buffer", "a.cs", "csharp", "rng.NextBytes(buffer);\nvar delay = new Random().Next(100);\n", nil, ""},
	{"go math rand token", "a.go", "go", "import \"math/rand\"\ntoken := fmt.Sprintf(\"%x\", rand.Int63())\n", []string{"go-insecure-random-secret"}, ""},
	{"go math rand delay", "a.go", "go", "import \"math/rand\"\ndelay := rand.Intn(100)\n", nil, ""},
	{"go crypto rand", "a.go", "go", "import \"crypto/rand\"\nkey, _ := rand.Int(rand.Reader, max)\n", nil, ""},
	{"php uniqid token", "a.php", "php", "<?php\n$token = md5(uniqid(rand(), true));\n", []string{"php-weak-hash", "php-insecure-random-secret"}, ""},
	{"php random_int", "a.php", "php", "<?php\n$token = bin2hex(random_bytes(32));\n$pick = rand(1, 6);\n", nil, ""},
	{"ruby rand token", "a.rb", "ruby", "token = (0...32).map { ('a'..'z').to_a[rand(26)] }.join\n", []string{"ruby-insecure-random-secret"}, ""},
	{"ruby sample key", "a.rb", "ruby", "api_key = chars.sample(32).join\n", []string{"ruby-insecure-random-secret"}, ""},
	{"ruby secure random", "a.rb", "ruby", "token = SecureRandom.hex(32)\npick = items.sample\n", nil, ""},
	{"c rand key", "a.c", "c", "#include <stdlib.h>\naes_key[i] = rand() % 256;\n", []string{"c-insecure-random-secret"}, ""},
	{"c rand map key", "a.c", "c", "#include <stdlib.h>\nchar *key = stringFromLongLong(rand() % count);\nauto iv = h128::random();\n", nil, ""},
	{"js math random ui key", "a.js", "javascript", "const key = Math.random().toString(36);\nconst yScaleKey = 'y_' + Math.random();\n", nil, ""},
	{"cs secure random nextbytes", "a.cs", "csharp", "SecureRandom random = new SecureRandom();\nrandom.NextBytes(iv);\n", nil, ""},
	{"c rand plain", "a.c", "c", "#include <stdlib.h>\nint r = rand();\n", nil, ""},
	{"shell random password", "a.sh", "shell", "PASSWORD=\"pw$RANDOM$RANDOM\"\n", []string{"shell-insecure-random-secret"}, ""},
	{"shell random sleep", "a.sh", "shell", "SLEEP=$((RANDOM % 10))\nN=$RANDOM\n", nil, ""},
	{"cs disable old tls", "a.cs", "csharp", "using System.Net;\nServicePointManager.SecurityProtocol &= ~(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls | SecurityProtocolType.Tls11);\n", nil, ""},
	{"cs enable old tls", "a.cs", "csharp", "using System.Net;\nServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;\n", []string{"cs-ssl-old-protocol"}, ""},
	{"cs tls12 only", "a.cs", "csharp", "using System.Net;\nServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;\n", []string{"cs-tls12-cap"}, model.LevelCritical},
	{"java generic SSL context", "A.java", "java", "import javax.net.ssl.*;\nSSLContext c = SSLContext.getInstance(\"SSL\");\n", nil, ""},
	{"java tls12 context", "A.java", "java", "import javax.net.ssl.*;\nSSLContext c = SSLContext.getInstance(\"TLSv1.2\");\n", []string{"java-tls12-cap"}, model.LevelCritical},
	{"java tls12 and 13", "A.java", "java", "import javax.net.ssl.*;\ns.setEnabledProtocols(new String[]{\"TLSv1.3\", \"TLSv1.2\"});\n", nil, ""},
	{"go weak suite", "a.go", "go", "import \"crypto/tls\"\nc := &tls.Config{\n\tCipherSuites: []uint16{\n\t\ttls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,\n\t\ttls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,\n\t},\n}\n", []string{"go-tls-weak-suite", "go-tls-weak-suite"}, ""},
	{"go good suite", "a.go", "go", "import \"crypto/tls\"\nc := &tls.Config{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}\n", nil, ""},
	{"c weak cipher list", "a.c", "c", "#include <openssl/ssl.h>\nSSL_CTX_set_cipher_list(ctx, \"DES-CBC3-SHA:AES128-SHA\");\n", []string{"c-openssl-weak-cipher-list"}, ""},
	{"c cipher list exclusions", "a.c", "c", "#include <openssl/ssl.h>\nSSL_CTX_set_cipher_list(ctx, \"HIGH:!aNULL:!MD5:!RC4:-3DES:!DES\");\n", nil, ""},
	{"c weak cipher list later", "a.c", "c", "#include <openssl/ssl.h>\nSSL_set_cipher_list(ssl, \"ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA\");\n", []string{"c-openssl-weak-cipher-list"}, ""},
	{"go min version assign", "a.go", "go", "import \"crypto/tls\"\ncfg.MinVersion = tls.VersionTLS10\n", []string{"go-tls-old-version"}, ""},
	{"go max version", "a.go", "go", "import \"crypto/tls\"\ncfg := &tls.Config{MaxVersion: tls.VersionTLS12}\n", []string{"go-tls12-cap"}, model.LevelCritical},
	{"go curves multi-line", "a.go", "go", "import \"crypto/tls\"\nc := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}\n", []string{"go-tls-curves-no-pq"}, ""},
	{"go curves multi-line pq", "a.go", "go", "import \"crypto/tls\"\nc := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n\t},\n}\n", []string{"go-tls-curves-pq-below-cnsa2"}, model.LevelMedium},
	{"go curves cnsa2", "a.go", "go", "import \"crypto/tls\"\nc := &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}}\n", []string{"go-tls-curves-pq-cnsa2"}, model.LevelOK},
	{"java named groups classic", "A.java", "java", "import javax.net.ssl.*;\nSSLParameters p = new SSLParameters();\np.setNamedGroups(new String[]{\"x25519\", \"secp256r1\"});\n", []string{"java-tls-named-groups-no-pq"}, model.LevelCritical},
	{"java named groups multi-line pq", "A.java", "java", "import javax.net.ssl.*;\np.setNamedGroups(new String[] {\n    \"X25519MLKEM768\",\n    \"x25519\"\n});\n", nil, ""},
	{"java named groups multi-line classic", "A.java", "java", "import javax.net.ssl.*;\np.setNamedGroups(new String[] {\n    \"x25519\",\n    \"secp256r1\"\n});\n", []string{"java-tls-named-groups-no-pq"}, model.LevelCritical},
	{"java group name table", "A.java", "java", "X25519MLKEM768(0x11ec, \"X25519MLKEM768\"),\nSECP384R1MLKEM1024(0x11ed, \"SecP384r1MLKEM1024\"),\nreturn \"MLKEM1024\";\n", nil, ""},
	{"java named groups property in a message", "A.java", "java", "static final String NAMED_GROUPS_PROPERTY = \"jdk.tls.namedGroups\";\nString m = \"not excluded by the '%s' or '%s' property\".formatted(NAMED_GROUPS_PROPERTY, \"jdk.tls.disabledAlgorithms\");\n", nil, ""},
	{"java named groups cnsa2", "A.java", "java", "import javax.net.ssl.*;\np.setNamedGroups(new String[]{\"SecP384r1MLKEM1024\", \"X25519MLKEM768\"});\n", []string{"java-tls-named-groups-pq-cnsa2"}, model.LevelOK},
	{"java named groups variable", "A.java", "java", "import javax.net.ssl.*;\np.setNamedGroups(groups);\n", nil, ""},
	{"java named groups property classic", "A.java", "java", "System.setProperty(\"jdk.tls.namedGroups\", \"x25519,secp256r1\");\n", []string{"java-tls-named-groups-no-pq"}, model.LevelCritical},
	{"java named groups property pq", "A.java", "java", "System.setProperty(\"jdk.tls.namedGroups\", \"x25519mlkem768,x25519\");\n", []string{"java-tls-named-groups-pq-below-cnsa2"}, model.LevelMedium},
	{"java lms", "A.java", "java", "import java.security.KeyPairGenerator;\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"LMS\", \"BCPQC\");\n", []string{"java-lms"}, model.LevelOK},
	{"java xmss", "A.java", "java", "import org.bouncycastle.pqc.jcajce.spec.XMSSParameterSpec;\ng.initialize(XMSSParameterSpec.SHA2_10_256);\n", []string{"java-xmss"}, model.LevelOK},
	{"py lms params", "a.py", "python", "import hashlib\nLMS_SHA256_M32_H5 = 0x00000005\n", []string{"py-lms-params"}, model.LevelOK},
	{"py xmss params", "a.py", "python", "PARAMS = \"XMSS-SHA2_10_256\"\n", []string{"py-xmss-params"}, model.LevelOK},
	{"py pyca getattr", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric import mlkem\ncls = getattr(mlkem, f\"MLKEM{LEVEL}PrivateKey\")\n", []string{"py-pyca-pq-runtime-size"}, model.LevelInfo},
	{"py md5 in a dispatch table", "a.py", "python", "import hashlib\nCHECKSUMS = {\n    \"legacy\": hashlib.md5,\n    \"default\": hashlib.sha256,\n}\n", []string{"py-hashlib-md5"}, model.LevelHigh},
	{"py hmac sha1 by name", "a.py", "python", "import hashlib, hmac\nmac = hmac.new(key, msg, hashlib.sha1)\nt = pyotp.TOTP(s, digest=hashlib.sha1)\nm = hmac.new(key, msg, digestmod=hashlib.md5)\n", []string{"py-otp-sha1"}, model.LevelInfo},
	{"py pyca getattr sha1", "a.py", "python", "from cryptography.hazmat.primitives import hashes\nh = hashes.Hash(getattr(hashes, \"SHA1\")())\nk = hashes.Hash(getattr(hashes, \"SHA384\")())\n", []string{"py-cryptography-weak-hash"}, ""},
	{"cs md5 factory by name", "a.cs", "csharp", "using System.Security.Cryptography;\nvar d = new Dictionary<string, Func<HashAlgorithm>> {\n    [\"legacy\"] = MD5.Create,\n    [\"modern\"] = SHA512.Create,\n};\nvar n = new HashAlgorithmName(\"SHA1\");\n", []string{"cs-weak-hash", "cs-weak-hash"}, ""},
	{"c getters in a table", "a.c", "c", "#include <openssl/evp.h>\nstatic const struct p P = {\"ledger\", EVP_sha1};\nstatic const struct c C = {\"pin\", EVP_des_ede3_ecb};\nstatic const struct g G = {\"ok\", EVP_sha384};\n", []string{"c-openssl-weak-hash", "c-openssl-weak-cipher"}, ""},
	{"go constructors as values", "a.go", "go", "import (\n\t\"crypto\"\n\t\"crypto/des\"\n\t\"crypto/mlkem\"\n)\nvar newBlock = des.NewTripleDESCipher\nvar gen = mlkem.GenerateKey768\nvar h = crypto.SHA1\nvar k = mlkem.GenerateKey1024\n", []string{"go-weak-cipher", "go-mlkem-768", "go-weak-hash", "go-mlkem-1024"}, ""},
	{"go crypto hash in a switch", "a.go", "go", "import \"crypto\"\nswitch h {\ncase crypto.SHA1:\n}\nvar ok = crypto.SHA384\n", nil, ""},
	{"go crypto hash compared to refuse it", "a.go", "go", "import \"crypto\"\nif h == crypto.SHA1 || crypto.MD5 != g {\n\treturn errWeak\n}\n", nil, ""},
	{"py hash setting", "settings.py", "python", "TOKEN_DIGEST = \"sha1\"\nSESSION_HASH = \"sha256\"\ndigest = \"md5\"\nLABEL = \"MD5\"\n", []string{"py-weak-hash-setting"}, model.LevelHigh},
	{"java hash setting", "CryptoConfig.java", "java", "public final class CryptoConfig {\n    public static final String TOKEN_DIGEST = \"SHA-1\";\n    public static final String SESSION_TRANSFORM = \"AES/GCM/NoPadding\";\n    static final String LABEL = \"MD5\";\n    static final String AUDIT_HASH = \"SHA-384\";\n}\n", []string{"java-weak-hash-setting"}, model.LevelHigh},
	{"ssh host keys", "sshd_config_pq", "conf", "HostKey /etc/ssh/ssh_host_ed25519_key\nHostKeyAlgorithms ssh-ed25519\nKexAlgorithms mlkem768x25519-sha256\n", []string{"conf-ssh-hostkey-classic", "conf-ssh-hostkey-classic", "conf-ssh-kex-mlkem768"}, model.LevelInfo},
	{"py from import md5", "a.py", "python", "from hashlib import md5\nh = md5(b'x')\n", []string{"py-hashlib-md5"}, ""},
	{"py def md5", "a.py", "python", "import hashlib\ndef md5(x):\n    return hashlib.sha256(x)\n", nil, ""},
	{"js webcrypto sha1", "a.mjs", "javascript", "const { subtle } = globalThis.crypto;\nconst d = await subtle.digest(\"SHA-1\", data);\n", []string{"js-webcrypto-weak-hash"}, ""},
	{"js webcrypto sha384", "a.mjs", "javascript", "const { subtle } = globalThis.crypto;\nconst d = await subtle.digest(\"SHA-384\", data);\n", nil, ""},
	{"py decrepit TripleDES", "a.py", "python", "from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\nc = Cipher(TripleDES(key), modes.CBC(iv))\n", []string{"py-cryptography-weak-cipher"}, ""},
	{"c dh by name", "a.c", "c", "#include <openssl/evp.h>\nEVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, \"DH\", NULL);\n", []string{"c-openssl-dh-dsa"}, ""},
	{"py new MD5", "a.py", "python", "import hashlib\nh = hashlib.new('MD5')\n", []string{"py-hashlib-md5"}, ""},
	{"py cryptography sha1", "a.py", "python", "from cryptography.hazmat.primitives import hashes\nh = hashes.Hash(hashes.SHA1())\n", []string{"py-cryptography-weak-hash"}, ""},
	{"py cryptography 3des", "a.py", "python", "from cryptography.hazmat.primitives.ciphers import algorithms\nc = algorithms.TripleDES(key)\n", []string{"py-cryptography-weak-cipher"}, ""},
	{"py tls12 cap", "a.py", "python", "import ssl\nctx.maximum_version = ssl.TLSVersion.TLSv1_2\n", []string{"py-ssl-tls12-cap"}, model.LevelCritical},
	{"py jwt list", "a.py", "python", "import jwt\njwt.decode(t, k, algorithms=[\"HS256\", \"RS256\"])\n", []string{"py-jwt-classic-alg"}, ""},
	{"py jose one finding per line", "a.py", "python", "from jose import jwt\nt = jwt.encode(c, k, algorithm=\"RS256\")\n", []string{"py-jwt-classic-alg"}, ""},
	{"py authlib header", "a.py", "python", "from authlib.jose import jwt\nt = jwt.encode({\"alg\": \"EdDSA\"}, c, k)\n", []string{"py-jwt-classic-alg"}, ""},
	{"py rsa 1024 weak", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n", []string{"py-cryptography-rsa-keygen"}, model.LevelHigh},
	{"py rsa 3072", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n", []string{"py-cryptography-rsa-keygen"}, model.LevelCritical},
	{"c tls12 cap", "a.c", "c", "#include <openssl/ssl.h>\nSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n", []string{"c-openssl-tls12-cap"}, model.LevelCritical},
	{"c slh-dsa", "a.c", "c", "#include <openssl/evp.h>\nEVP_PKEY_CTX_new_from_name(NULL, \"SLH-DSA-SHA2-256s\", NULL);\n", []string{"c-openssl-slh-dsa"}, model.LevelMedium},
	{"c liboqs kyber", "a.c", "c", "#include <oqs/oqs.h>\nOQS_KEM_new(OQS_KEM_alg_kyber_1024);\n", []string{"c-liboqs-kyber"}, model.LevelMedium},
	{"c wolfssl 5.9 hybrid groups", "a.c", "c", "#include <wolfssl/ssl.h>\nwolfSSL_UseKeyShare(ssl, WOLFSSL_X25519MLKEM768);\nwolfSSL_UseKeyShare(ssl, WOLFSSL_SECP384R1MLKEM1024);\nwolfSSL_UseKeyShare(ssl, WOLFSSL_MLKEM1024X448);\n", []string{"c-wolfssl-pq-below-cnsa2", "c-wolfssl-pq-cnsa2", "c-wolfssl-pq-cnsa2"}, model.LevelMedium},
	{"c wolfssl kyber1024", "a.c", "c", "#include <wolfssl/ssl.h>\nwolfSSL_UseKeyShare(ssl, KYBER1024);\n", []string{"c-wolfssl-kyber"}, model.LevelMedium},
	{"rust oqs kyber", "a.rs", "rust", "use oqs::kem;\nlet k = kem::Kem::new(kem::Algorithm::Kyber1024)?;\n", []string{"rust-oqs-kyber"}, model.LevelMedium},
	{"php md5", "a.php", "php", "<?php\n$etag = md5($body);\n", []string{"php-weak-hash"}, model.LevelHigh},
	{"ruby md5 etag", "a.rb", "ruby", "require 'digest'\netag = Digest::MD5.hexdigest(body)\n", []string{"ruby-weak-hash"}, "info"},

	//c
	{"c digest by nid", "a.c", "c", "#include <openssl/evp.h>\nEVP_DigestInit_ex(ctx, EVP_get_digestbynid(NID_sha1), NULL);\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c digest by name", "a.c", "c", "#include <openssl/evp.h>\nconst EVP_MD *md = EVP_get_digestbyname(\"MD5\");\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c sha256 by nid is fine", "a.c", "c", "#include <openssl/evp.h>\nconst EVP_MD *md = EVP_get_digestbynid(NID_sha256);\n", nil, ""},
	{"c digest getter behind a define", "a.c", "c", "#include <openssl/evp.h>\n#define FINGERPRINT_MD EVP_sha1\nEVP_DigestInit_ex(ctx, FINGERPRINT_MD(), NULL);\n", []string{"c-openssl-weak-hash"}, model.LevelHigh},
	{"c sha384 getter behind a define is fine", "a.c", "c", "#include <openssl/evp.h>\n#define FINGERPRINT_MD EVP_sha384\nEVP_DigestInit_ex(ctx, FINGERPRINT_MD(), NULL);\n", nil, ""},
	{"c boringssl x25519", "a.c", "c", "#include <openssl/curve25519.h>\nX25519_keypair(pub, priv);\n", []string{"c-boringssl-curve25519"}, model.LevelCritical},
	{"c boringssl ed25519 sign", "a.c", "c", "#include <openssl/curve25519.h>\nif (!ED25519_sign(sig, msg, len, priv)) return 1;\n", []string{"c-boringssl-curve25519"}, model.LevelCritical},
	{"c liboqs slh-dsa", "a.c", "c", "#include <oqs/oqs.h>\nif (OQS_SIG_slh_dsa_pure_sha2_128s_keypair(pk, sk) != OQS_SUCCESS) return 1;\n", []string{"c-liboqs-slh-dsa"}, model.LevelMedium},
	{"c liboqs ml-dsa by name from a define", "a.c", "c", "#include <oqs/oqs.h>\n#define RELEASE_SIGNER \"ML-DSA-87\"\nOQS_SIG *sig = OQS_SIG_new(RELEASE_SIGNER);\n", []string{"c-liboqs-cnsa2"}, model.LevelInfo},
	{"c liboqs ml-kem-768 function", "a.c", "c", "#include <oqs/oqs.h>\nOQS_KEM_ml_kem_768_keypair(pk, sk);\n", []string{"c-liboqs-below-cnsa2"}, model.LevelMedium},
	{"c nid ml-kem-1024 without a library include", "kem.h", "c", "#include \"utils/blob.h\"\n#define S2N_NID_MLKEM1024 NID_MLKEM1024\n", []string{"c-openssl-nid-pq-cnsa2"}, model.LevelOK},
	{"c nid ml-dsa-65", "sig.c", "c", "int nid = NID_ML_DSA_65;\n", []string{"c-openssl-nid-pq-below-cnsa2"}, model.LevelMedium},
	{"c nid list of the library itself", "obj_mac.h", "c", "#define NID_ML_KEM_1024 1456\n", nil, ""},
	{"java post-quantum name only shown", "A.java", "java", "import java.security.*;\nlog.info(\"ML-KEM-1024\");\nString title = \"ML-KEM-1024\";\nvar k = KeyPairGenerator.getInstance(\"ML-KEM-1024\");\n", []string{"java-pq-cnsa2"}, model.LevelOK},
	{"c post-quantum name only printed", "a.c", "c", "#include <openssl/evp.h>\nprintf(\"ML-KEM-768 is on\\n\");\nputs(\"ML-KEM-768\");\n", nil, ""},
	{"php in a laravel blade page", "resources/views/a.blade.php", "php", "<b>{{ md5($user->email) }}</b>\n", []string{"php-weak-hash"}, ""},
	{"c boringssl hpke ml-kem-768", "a.c", "c", "#include <openssl/hpke.h>\nif (!EVP_HPKE_KEY_generate(key, EVP_hpke_mlkem768())) return 1;\n", []string{"c-openssl-pq-below-cnsa2"}, model.LevelMedium},
	{"c boringssl hpke x25519", "a.c", "c", "#include <openssl/hpke.h>\nEVP_HPKE_KEY_generate(key, EVP_hpke_x25519_hkdf_sha256());\n", []string{"c-boringssl-hpke-classic"}, model.LevelCritical},
	{"c boringssl hpke header declaration", "hpke.h", "c", "#include <openssl/hpke.h>\nOPENSSL_EXPORT const EVP_HPKE_KEM *EVP_hpke_mlkem768(void);\nOPENSSL_EXPORT const EVP_HPKE_KEM *EVP_hpke_x25519_hkdf_sha256(void);\n", nil, ""},
	{"c boringssl group ids", "a.c", "c", "#include <openssl/ssl.h>\nstatic const uint16_t groups[] = {SSL_GROUP_MLKEM1024, SSL_GROUP_X25519};\n", []string{"c-openssl-pq-cnsa2"}, model.LevelOK},
	{"c boringssl group id define", "ssl.h", "c", "#include <openssl/ssl.h>\n#define SSL_GROUP_X25519_MLKEM768 0x11ec\n", nil, ""},
	{"c boringssl curve25519 header declaration", "curve25519.h", "c", "#include <openssl/curve25519.h>\nOPENSSL_EXPORT void X25519_keypair(uint8_t out_public_value[32], uint8_t out_private_key[32]);\n", nil, ""},
	{"c capi rsa", "a.c", "c", "#include <wincrypt.h>\nCryptGenKey(h, CALG_RSA_KEYX, 0, &k);\n", []string{"c-capi-classic"}, model.LevelCritical},
	{"c cng mlkem768", "a.c", "c", "#include <bcrypt.h>\nBCryptSetProperty(k, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_768, 0, 0);\n", []string{"c-cng-pq-below-cnsa2"}, model.LevelMedium},
	{"c cryptopp rsa", "a.cpp", "c", "#include <cryptopp/rsa.h>\nCryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer s(k);\n", []string{"c-cryptopp-classic"}, model.LevelCritical},
	{"c cryptopp md5", "a.cpp", "c", "#include <cryptopp/md5.h>\nCryptoPP::Weak::MD5 h;\n", []string{"c-cryptopp-weak"}, model.LevelHigh},
	{"c cryptopp sha256", "a.cpp", "c", "#include <cryptopp/sha.h>\nCryptoPP::SHA256 h;\n", nil, ""},
	{"c liboqs mlkem768", "a.c", "c", "#include <oqs/oqs.h>\nOQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n", []string{"c-liboqs-below-cnsa2"}, model.LevelMedium},
	{"c liboqs mlkem1024", "a.c", "c", "#include <oqs/oqs.h>\nOQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);\n", []string{"c-liboqs-cnsa2"}, model.LevelInfo},
	{"c boringssl mlkem768", "a.c", "c", "#include <openssl/mlkem.h>\nMLKEM768_generate_key(pub, NULL, &priv);\n", []string{"c-boringssl-pq-below-cnsa2"}, model.LevelMedium},
	{"c boringssl mlkem768 sizes only", "a.c", "c", "#include <openssl/mlkem.h>\nuint8_t pub[MLKEM768_PUBLIC_KEY_BYTES];\n", nil, ""},
	{"c boringssl mldsa87", "a.c", "c", "#include <openssl/mldsa.h>\nMLDSA87_generate_key(pub, seed, &priv);\n", []string{"c-boringssl-pq-cnsa2"}, model.LevelOK},
	{"c boringssl xwing", "a.c", "c", "#include <openssl/xwing.h>\nXWING_generate_key(pub, &priv);\n", []string{"c-boringssl-xwing"}, model.LevelMedium},
	{"c boringssl slh-dsa", "a.c", "c", "#include <openssl/slhdsa.h>\nSLHDSA_SHA2_128S_generate_key(pub, priv);\n", []string{"c-boringssl-slh-dsa"}, model.LevelMedium},
	{"java bc mlkem768", "A.java", "java", "import org.bouncycastle.crypto.params.MLKEMParameters;\ngen.init(new MLKEMKeyGenerationParameters(rnd, MLKEMParameters.ml_kem_768));\n", []string{"java-bouncycastle-pq-below-cnsa2"}, model.LevelMedium},
	{"java bc mldsa87", "A.java", "java", "import org.bouncycastle.crypto.params.MLDSAParameters;\ngen.init(new MLDSAKeyGenerationParameters(rnd, MLDSAParameters.ml_dsa_87));\n", []string{"java-bouncycastle-pq-cnsa2"}, model.LevelOK},
	{"java bc md5", "A.java", "java", "import org.bouncycastle.crypto.digests.MD5Digest;\nMD5Digest d = new MD5Digest();\n", []string{"java-bouncycastle-weak-hash"}, model.LevelHigh},
	{"java bc hmac sha1", "A.java", "java", "import org.bouncycastle.crypto.macs.HMac;\nHMac mac = new HMac(new SHA1Digest());\n", []string{"java-bouncycastle-weak-hash"}, model.LevelInfo},
	{"java bc sha256", "A.java", "java", "import org.bouncycastle.crypto.digests.SHA256Digest;\nSHA256Digest d = new SHA256Digest();\n", nil, ""},
	{"java bc desede", "A.java", "java", "import org.bouncycastle.crypto.engines.DESedeEngine;\nBlockCipher c = new DESedeEngine();\n", []string{"java-bouncycastle-weak-cipher"}, model.LevelHigh},
	{"py pycryptodome md5", "a.py", "python", "from Crypto.Hash import MD5\nh = MD5.new(body)\n", []string{"py-pycryptodome-weak-hash"}, model.LevelHigh},
	{"py pycryptodome sha256", "a.py", "python", "from Crypto.Hash import SHA256\nh = SHA256.new(body)\n", nil, ""},
	{"py liboqs mlkem768", "a.py", "python", "import oqs\nwith oqs.KeyEncapsulation(\"ML-KEM-768\") as kem:\n", []string{"py-liboqs-below-cnsa2"}, model.LevelMedium},
	{"py liboqs mldsa87", "a.py", "python", "import oqs\nsigner = oqs.Signature('ML-DSA-87')\n", []string{"py-liboqs-cnsa2"}, model.LevelInfo},
	{"go x md4", "a.go", "go", "import \"golang.org/x/crypto/md4\"\nh := md4.New()\n", []string{"go-weak-hash"}, model.LevelHigh},
	{"go x blowfish", "a.go", "go", "import \"golang.org/x/crypto/blowfish\"\nc, err := blowfish.NewCipher(key)\n", []string{"go-weak-cipher"}, model.LevelHigh},
	{"c mbedtls rsa", "a.c", "c", "#include \"mbedtls/rsa.h\"\nmbedtls_rsa_gen_key(&rsa, f_rng, p_rng, 3072, 65537);\n", []string{"c-mbedtls-rsa"}, model.LevelCritical},
	{"c mbedtls md5", "a.c", "c", "#include \"mbedtls/md5.h\"\nmbedtls_md5(buf, len, out);\n", []string{"c-mbedtls-weak"}, model.LevelHigh},
	{"java des on next line", "A.java", "java", "import javax.crypto.Cipher;\nCipher c =\n    Cipher.getInstance(\n        \"DES/CBC/PKCS5Padding\", \"SunJCE\");\n", []string{"java-weak-cipher"}, model.LevelHigh},
	{"java aes on next line", "A.java", "java", "import javax.crypto.Cipher;\nCipher c = Cipher.getInstance(\n        \"AES/GCM/NoPadding\");\n", nil, ""},
	{"properties des", "app.properties", "conf", "cryptoAlg1=DES/ECB/PKCS5Padding\n", []string{"conf-properties-weak-cipher"}, model.LevelHigh},
	{"properties jasypt", "application.properties", "conf", "jasypt.encryptor.algorithm=PBEWithMD5AndDES\n", []string{"conf-properties-weak-cipher"}, model.LevelHigh},
	{"properties md5", "app.properties", "conf", "hashAlg1=MD5\n", []string{"conf-properties-weak-hash"}, model.LevelHigh},
	{"properties aes", "app.properties", "conf", "cryptoAlg2=AES/GCM/NoPadding\nhashAlg2=SHA-256\nlogin.message=Use DES carefully\n", nil, ""},
	{"c gcrypt rsa", "a.c", "c", "#include <gcrypt.h>\ngcry_sexp_build(&p, NULL, \"(genkey (rsa (nbits 4:3072)))\");\n", []string{"c-gcrypt-pk"}, model.LevelCritical},
	{"c gcrypt rsa 1024", "a.c", "c", "#include <gcrypt.h>\ngcry_sexp_build(&p, NULL, \"(genkey (rsa (nbits 4:1024)))\");\n", []string{"c-gcrypt-pk"}, model.LevelHigh},
	{"c gcrypt 3des", "a.c", "c", "#include <gcrypt.h>\ngcry_cipher_open(&h, GCRY_CIPHER_3DES, GCRY_CIPHER_MODE_CBC, 0);\n", []string{"c-gcrypt-weak-cipher"}, model.LevelHigh},
	{"c gcrypt sha1", "a.c", "c", "#include <gcrypt.h>\ngcry_md_hash_buffer(GCRY_MD_SHA1, out, buf, len);\n", []string{"c-gcrypt-weak-hash"}, model.LevelHigh},
	{"c gcrypt sha512", "a.c", "c", "#include <gcrypt.h>\ngcry_md_hash_buffer(GCRY_MD_SHA512, out, buf, len);\n", nil, ""},
	{"c glib md5", "a.c", "c", "#include <glib.h>\nGChecksum *c = g_checksum_new(G_CHECKSUM_MD5);\n", []string{"c-glib-weak-checksum"}, model.LevelHigh},
	{"c mlkem-native 768", "a.c", "c", "#include \"mlkem_native.h\"\nuint8_t pk[MLKEM768_PUBLICKEYBYTES];\n", []string{"c-mlkem-native-below-cnsa2"}, model.LevelMedium},
	{"c mlkem-native 1024", "a.c", "c", "#include <mlkem/mlkem_native.h>\nuint8_t pk[MLKEM1024_PUBLICKEYBYTES];\n", []string{"c-mlkem-native-1024"}, model.LevelOK},
	{"c own mlkem768 openssh", "kexmlkem768x25519.c", "c", "if (crypto_kem_mlkem768_keypair(cp, kex->mlkem768_client_key) != 0) {\n", []string{"c-own-mlkem-below-cnsa2"}, model.LevelMedium},
	{"c own mlkem1024", "a.c", "c", "crypto_kem_mlkem1024_enc(ct, ss, pk);\n", []string{"c-own-mlkem-1024"}, model.LevelOK},
	{"c own sntrup761", "a.c", "c", "crypto_kem_sntrup761_keypair(cp, kex->sntrup761_client_key);\n", []string{"c-own-sntrup761"}, model.LevelMedium},
	{"c own sntrup761 size only", "a.c", "c", "need = crypto_kem_sntrup761_PUBLICKEYBYTES + CURVE25519_SIZE;\n", nil, ""},
	{"c own mldsa65", "a.c", "c", "if (crypto_sign_mldsa65_verify(sig, msg, len, pk) != 0)\n", []string{"c-own-mldsa-below-cnsa2"}, model.LevelMedium},
	{"c own mldsa87", "a.c", "c", "crypto_sign_mldsa87_keypair(pk, sk);\n", []string{"c-own-mldsa-87"}, model.LevelOK},
	{"c ssh kex method", "kex.h", "c", "#define\tKEX_MLKEM768X25519_SHA256\t\"mlkem768x25519-sha256\"\n", []string{"c-ssh-kex-pq-method"}, model.LevelMedium},
	{"go hpke mlkem768x25519", "pq.go", "go", "import \"filippo.io/hpke\"\npk, err := hpke.MLKEM768X25519().NewPublicKey(b)\n", []string{"go-hpke-mlkem-below-cnsa2"}, model.LevelMedium},
	{"go hpke mlkem1024", "a.go", "go", "import \"crypto/hpke\"\nk := hpke.MLKEM1024P384()\n", []string{"go-hpke-mlkem-1024"}, model.LevelOK},
	{"k8s cert-manager rsa", "cert.yaml", "k8s", "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA\n    size: 2048\n", []string{"k8s-cert-manager-key"}, model.LevelCritical},
	{"k8s cert-manager rsa 1024", "cert.yaml", "k8s", "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: \"RSA\"\n    size: 1024\n", []string{"k8s-cert-manager-key"}, model.LevelHigh},
	{"k8s other algorithm key", "job.yaml", "k8s", "apiVersion: batch/v1\nkind: Job\nenv:\n  algorithm: RSA\n", nil, ""},
	{"k8s ingress-nginx old tls", "cm.yaml", "k8s", "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: \"TLSv1 TLSv1.1 TLSv1.2\"\n", []string{"k8s-tls-old"}, model.LevelHigh},
	{"k8s ingress-nginx tls12 tls13", "cm.yaml", "k8s", "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n", nil, ""},
	{"k8s annotation old tls", "ing.yaml", "k8s", "metadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-protocols: TLSv1.1 TLSv1.2\n", []string{"k8s-tls-old"}, ""},
	{"k8s traefik tls10", "tlsoption.yaml", "k8s", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  minVersion: VersionTLS10\n", []string{"k8s-tls-old"}, ""},
	{"k8s istio tls11", "gw.yaml", "k8s", "kind: Gateway\n      tls:\n        minProtocolVersion: TLSV1_1\n", []string{"k8s-tls-old"}, ""},
	{"k8s weak ciphers", "cm.yaml", "k8s", "data:\n  ssl-ciphers: \"ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA\"\n", []string{"k8s-tls-weak-cipher"}, ""},
	{"k8s ciphers excluded", "cm.yaml", "k8s", "data:\n  ssl-ciphers: \"ECDHE-RSA-AES256-GCM-SHA384:!RC4:!3DES\"\n", nil, ""},
	{"k8s curves classic", "cm.yaml", "k8s", "data:\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n", []string{"k8s-groups-no-pq"}, model.LevelCritical},
	{"k8s curves auto", "cm.yaml", "k8s", "data:\n  ssl-ecdh-curve: auto\n", nil, ""},
	{"k8s curves hybrid", "cm.yaml", "k8s", "data:\n  ssl-ecdh-curve: \"X25519MLKEM768:X25519\"\n", []string{"k8s-groups-pq-below-cnsa2"}, model.LevelMedium},
	{"k8s curves 1024", "cm.yaml", "k8s", "data:\n  ssl-ecdh-curve: \"SecP384r1MLKEM1024:X25519MLKEM768\"\n", []string{"k8s-groups-pq-cnsa2"}, model.LevelOK},
	{"k8s aescbc", "enc.yaml", "k8s", "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - providers:\n      - aescbc:\n          keys: []\n      - identity: {}\n", []string{"k8s-encryption-aescbc"}, model.LevelInfo},
	{"go hpke classic only", "a.go", "go", "import \"crypto/hpke\"\nk := hpke.DHKEM(ecdh.X25519())\n", nil, ""},
	{"go circl mlkem768", "a.go", "go", "import \"github.com/cloudflare/circl/kem/mlkem/mlkem768\"\npk, sk, _ := mlkem768.GenerateKeyPair(nil)\n", []string{"go-circl-pq-below-cnsa2"}, model.LevelMedium},
	{"go circl mldsa87", "a.go", "go", "import \"github.com/cloudflare/circl/sign/mldsa/mldsa87\"\npk, sk, _ := mldsa87.GenerateKey(nil)\n", []string{"go-circl-pq-cnsa2"}, model.LevelOK},
	{"go circl kyber", "a.go", "go", "import \"github.com/cloudflare/circl/kem/kyber/kyber768\"\npk, sk, _ := kyber768.GenerateKeyPair(nil)\n", []string{"go-circl-kyber-dilithium"}, model.LevelMedium},
	{"go circl slh-dsa", "a.go", "go", "import \"github.com/cloudflare/circl/sign/slhdsa\"\nid := slhdsa.SHA2_128s\n", []string{"go-circl-slhdsa"}, model.LevelMedium},
	{"go tink ecdsa", "a.go", "go", "import \"github.com/tink-crypto/tink-go/v2/signature\"\nh, _ := keyset.NewHandle(signature.ECDSAP256KeyTemplate())\n", []string{"go-tink-classic"}, model.LevelCritical},
	{"java tink ecies", "A.java", "java", "import com.google.crypto.tink.hybrid.HybridKeyTemplates;\nKeysetHandle h = KeysetHandle.generateNew(HybridKeyTemplates.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM);\n", []string{"java-tink-classic"}, model.LevelCritical},
	{"java tink ml-dsa-65", "A.java", "java", "import com.google.crypto.tink.signature.MlDsaParameters;\nKeysetHandle h = KeysetHandle.generateNew(MlDsaParameters.create(MlDsaParameters.MlDsaInstance.ML_DSA_65, MlDsaParameters.Variant.TINK));\n", []string{"java-tink-mldsa-below-cnsa2"}, model.LevelMedium},
	{"java tink ml-dsa-87 static import", "A.java", "java", "import static com.google.crypto.tink.signature.MlDsaParameters.MlDsaInstance.ML_DSA_87;\nimport com.google.crypto.tink.signature.MlDsaParameters;\nvar p = MlDsaParameters.create(ML_DSA_87, MlDsaParameters.Variant.NO_PREFIX);\n", []string{"java-tink-mldsa-87"}, model.LevelOK},
	{"java tink slh-dsa", "A.java", "java", "import com.google.crypto.tink.signature.SlhDsaParameters;\nvar p = SlhDsaParameters.createSlhDsaWithSha2And128S(SlhDsaParameters.Variant.NO_PREFIX);\n", []string{"java-tink-slh-dsa"}, model.LevelMedium},
	{"java tink aead", "A.java", "java", "import com.google.crypto.tink.aead.AeadKeyTemplates;\nKeysetHandle h = KeysetHandle.generateNew(AeadKeyTemplates.AES256_GCM);\n", nil, ""},
	{"py pynacl", "a.py", "python", "from nacl.signing import SigningKey\nk = SigningKey.generate()\n", []string{"py-pynacl-classic"}, model.LevelCritical},
	{"py pynacl secretbox", "a.py", "python", "import nacl.secret\nbox = nacl.secret.SecretBox(key)\n", nil, ""},
	{"py tink", "a.py", "python", "import tink\nfrom tink import signature\nh = tink.new_keyset_handle(signature.signature_key_templates.ECDSA_P256)\n", []string{"py-tink-classic"}, model.LevelCritical},
	{"js cryptojs des", "a.js", "javascript", "const CryptoJS = require('crypto-js');\nconst c = CryptoJS.TripleDES.encrypt(msg, key);\n", []string{"js-cryptojs-weak-cipher"}, model.LevelHigh},
	{"js cryptojs md5", "a.js", "javascript", "import CryptoJS from 'crypto-js';\nconst h = CryptoJS.MD5(body).toString();\n", []string{"js-cryptojs-weak-hash"}, model.LevelHigh},
	{"js cryptojs passphrase", "a.js", "javascript", "import CryptoJS from 'crypto-js';\nconst c = CryptoJS.AES.encrypt(msg, 'secret passphrase');\n", []string{"js-cryptojs-passphrase"}, model.LevelHigh},
	{"js cryptojs sha256", "a.js", "javascript", "import CryptoJS from 'crypto-js';\nconst h = CryptoJS.SHA256(body);\n", nil, ""},
	{"swift cryptoswift md5", "a.swift", "swift", "import CryptoSwift\nlet h = data.md5()\n", []string{"swift-cryptoswift-weak"}, model.LevelHigh},
	{"swift cryptoswift rsa", "a.swift", "swift", "import CryptoSwift\nlet k = try RSA(keySize: 2048)\n", []string{"swift-cryptoswift-rsa"}, model.LevelCritical},
	{"swift sodium", "a.swift", "swift", "import Sodium\nlet kp = sodium.box.keyPair()!\n", []string{"swift-sodium-classic"}, model.LevelCritical},
	{"c wolfssl dh", "a.c", "c", "#include <wolfssl/wolfcrypt/dh.h>\nwc_DhAgree(&key, agree, &agreeSz, priv, privSz, pub, pubSz);\n", []string{"c-wolfssl-dh-dsa"}, model.LevelCritical},
	{"c wolfssl ecc", "a.c", "c", "#include <wolfssl/wolfcrypt/ecc.h>\nwc_ecc_make_key(&rng, 32, &key);\n", []string{"c-wolfssl-ecc"}, model.LevelCritical},
	{"c dereference line", "a.c", "c", "#include <openssl/evp.h>\n*md = EVP_md5();\n", []string{"c-openssl-weak-hash"}, ""},
	{"c block comment", "a.c", "c", "#include <openssl/evp.h>\n/*\n md = EVP_md5();\n*/\nint x;\n", nil, ""},
	{"c comment after code", "a.c", "c", "#include <openssl/evp.h>\nint x; /* old code:\n   md = EVP_md5();\n*/\n", nil, ""},

	//conf
	{"ssh sntrup", "sshd_config", "conf", "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n", []string{"conf-ssh-kex-sntrup"}, model.LevelMedium},
	{"ssh hmac-md5", "sshd_config", "conf", "MACs hmac-md5,hmac-sha2-256\n", []string{"conf-ssh-weak-mac"}, model.LevelHigh},
	{"nginx plus rc4", "nginx.conf", "conf", "ssl_ciphers ALL:+RC4;\n", []string{"conf-tls-weak-cipher"}, ""},
	{"nginx excluded rc4", "nginx.conf", "conf", "ssl_ciphers HIGH:!aNULL:!RC4:!MD5;\n", nil, ""},
	{"postfix protocol list", "main.cf", "conf", "smtpd_tls_protocols = TLSv1, TLSv1.1, TLSv1.2\n", []string{"conf-tls-old"}, ""},
	{"postfix excluded protocols", "main.cf", "conf", "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\n", nil, ""},
	{"postfix minimum", "main.cf", "conf", "smtpd_tls_mandatory_protocols = >=TLSv1.2\n", nil, ""},

	//csharp
	{"cs dsa", "a.cs", "csharp", "using System.Security.Cryptography;\nusing var d = DSA.Create(2048);\n", []string{"cs-dsa"}, model.LevelHigh},
	{"cs mldsa65", "a.cs", "csharp", "using System.Security.Cryptography;\nusing var k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);\n", []string{"cs-mldsa-below-87"}, model.LevelMedium},
	{"cs mldsa87", "a.cs", "csharp", "using System.Security.Cryptography;\nusing var k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);\n", []string{"cs-mldsa-87"}, model.LevelOK},

	//go
	{"go dsa", "a.go", "go", "import \"crypto/dsa\"\ndsa.GenerateParameters(&p, rand.Reader, dsa.L2048N256)\n", []string{"go-dsa"}, model.LevelHigh},
	{"go ecdh", "a.go", "go", "import \"crypto/ecdh\"\nk, _ := ecdh.X25519().GenerateKey(rand.Reader)\n", []string{"go-ecdh"}, model.LevelCritical},
	{"go ed25519", "a.go", "go", "import \"crypto/ed25519\"\npub, priv, _ := ed25519.GenerateKey(nil)\n", []string{"go-ed25519"}, model.LevelCritical},
	{"go mlkem768", "a.go", "go", "import \"crypto/mlkem\"\ndk, _ := mlkem.GenerateKey768()\n", []string{"go-mlkem-768"}, model.LevelMedium},
	{"go 3des", "a.go", "go", "import \"crypto/des\"\nb, _ := des.NewTripleDESCipher(key)\n", []string{"go-weak-cipher"}, model.LevelHigh},
	{"go x curve25519", "a.go", "go", "import \"golang.org/x/crypto/curve25519\"\nout, _ := curve25519.X25519(priv, curve25519.Basepoint)\n", []string{"go-x-curve25519"}, model.LevelCritical},
	{"go mldsa65", "a.go", "go", "import \"crypto/mldsa\"\nk, _ := mldsa.GenerateKey(mldsa.MLDSA65())\n", []string{"go-mldsa-below-87"}, model.LevelMedium},
	{"go mldsa87", "a.go", "go", "import \"crypto/mldsa\"\nk, _ := mldsa.GenerateKey(mldsa.MLDSA87())\n", []string{"go-mldsa-87"}, model.LevelOK},
	{"go dereference", "a.go", "go", "import \"crypto/sha1\"\n*h = sha1.New()\n", []string{"go-weak-hash"}, ""},
	{"go hash as a bucket key", "a.go", "go", "import \"crypto/sha1\"\nfunc (f *BucketFactory) BucketKey(s string) string {\n\th := sha1.New()\n\treturn \"\"\n}\n", []string{"go-weak-hash"}, "info"},
	{"go hash as a certificate key id", "a.go", "go", "import \"crypto/sha1\"\nfunc sha1SubjectKeyID(b []byte) []byte {\n\th := sha1.Sum(b)\n\treturn h[:]\n}\n", []string{"go-weak-hash"}, "info"},
	{"go hash of a password", "a.go", "go", "import \"crypto/sha1\"\nfunc ScrambleMysqlNativePassword(s []byte) []byte {\n\tcrypt := sha1.New()\n\treturn nil\n}\n", []string{"go-weak-hash"}, "high"},
	{"go hash after a key function ended", "a.go", "go", "import \"crypto/sha1\"\nfunc cacheKey() string {\n\treturn \"\"\n}\n\nvar h = sha1.New()\n", []string{"go-weak-hash"}, "high"},
	{"go hash in a tag function", "a.go", "go", "import \"crypto/sha1\"\nfunc computeTag(key []byte) []byte {\n\th := sha1.New()\n\treturn nil\n}\n", []string{"go-weak-hash"}, "high"},
	{"go hash in a signing checksum function", "a.go", "go", "import \"crypto/sha1\"\nfunc (s *Signer) SignChecksum(b []byte) []byte {\n\th := sha1.Sum(b)\n\treturn h[:]\n}\n", []string{"go-weak-hash"}, "high"},
	{"go hash deriving a cache key", "a.go", "go", "import \"crypto/md5\"\nfunc deriveCacheKey(p string) string {\n\th := md5.Sum([]byte(p))\n\treturn \"\"\n}\n", []string{"go-weak-hash"}, "high"},
	{"go algorithm value in a checksum function", "a.go", "go", "import \"crypto\"\nfunc fileChecksum() crypto.Hash {\n\treturn crypto.SHA1\n}\n", []string{"go-weak-hash"}, "high"},
	{"lua redis script sha", "a.lua", "lua", "local incr_script_sha = to_hex(ngx.sha1_bin(incr_script))\n", []string{"lua-weak-hash"}, "info"},
	{"lua md5 of a subscription secret", "a.lua", "lua", "local sig = ngx.md5(subscription_secret)\n", []string{"lua-weak-hash"}, "high"},
	{"go doc block", "a.go", "go", "import \"crypto/md5\"\n/*\nmd5.Sum(b) was the old way\n*/\nvar x int\n", nil, ""},
	{"go md5 constructor as a value", "a.go", "go", "import \"crypto/md5\"\nvar newChecksum = md5.New\n", []string{"go-weak-hash"}, "high"},
	{"go hmac md5", "a.go", "go", "import (\n\t\"crypto/hmac\"\n\t\"crypto/md5\"\n)\nh = hmac.New(md5.New, rawsecret)\n", []string{"go-weak-hash-hmac"}, "info"},
	{"go pbkdf2 sha1", "a.go", "go", "import \"crypto/sha1\"\nclearKey := pbkdf2.Key([]byte(passphrase), []byte(salt), 4096, 32, sha1.New)\n", []string{"go-weak-hash-hmac"}, "info"},
	{"go hmac token sha1", "a.go", "go", "import \"crypto/sha1\"\nturnToken, err := m.turnHmacToken.GenerateToken(sha1.New)\n", []string{"go-weak-hash-hmac"}, "info"},
	{"go sha1 value to another call", "a.go", "go", "import \"crypto/sha1\"\nd := digest(sha1.New)\n", []string{"go-weak-hash"}, "high"},
	{"go md4 constructor passed", "a.go", "go", "import \"golang.org/x/crypto/md4\"\nd := digest(md4.New, data)\n", []string{"go-weak-hash"}, "high"},
	{"go sha256 constructor value is fine", "a.go", "go", "import \"crypto/sha256\"\nvar newSum = sha256.New\n", nil, ""},
	{"go import alias", "a.go", "go", "import (\n\tfp \"crypto/sha1\"\n\t\"fmt\"\n)\nfunc main() { fmt.Println(fp.Sum(nil)) }\n", []string{"go-weak-hash"}, "high"},
	{"go import alias of a major version path", "a.go", "go", "import (\n\tjwtv5 \"github.com/golang-jwt/jwt/v5\"\n)\nvar m = jwtv5.SigningMethodRS256\n", []string{"go-jwt-classic-alg"}, model.LevelCritical},
	{"go dot import", "a.go", "go", "import (\n\t. \"crypto/md5\"\n\t\"fmt\"\n)\nfunc main() { fmt.Println(Sum(nil)) }\n", []string{"go-weak-hash"}, "high"},
	{"go two dot imports are not guessed", "a.go", "go", "import (\n\t. \"crypto/md5\"\n\t. \"crypto/sha256\"\n)\nvar x = Sum256(nil)\n", nil, ""},
	{"go blank import alias is not a name", "a.go", "go", "import (\n\t_ \"crypto/sha1\"\n)\nvar x = 1\n", nil, ""},
	{"go x ssh weak kex", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\ncfg := ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519, ssh.InsecureKeyExchangeDH1SHA1}}\n", []string{"go-x-ssh-weak-kex", "go-x-ssh-kex-classic"}, model.LevelHigh},
	{"go x ssh weak kex by name", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\nkex = \"diffie-hellman-group14-sha1\"\n", []string{"go-x-ssh-weak-kex"}, model.LevelHigh},
	{"go x ssh kex with mlkem", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\ncfg := ssh.Config{\n\tKeyExchanges: []string{\n\t\tssh.KeyExchangeMLKEM768X25519,\n\t\tssh.KeyExchangeCurve25519,\n\t},\n}\n", []string{"go-x-ssh-kex-mlkem768"}, model.LevelMedium},
	{"go x ssh classic kex list", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\ncfg := ssh.Config{\n\tKeyExchanges: []string{\n\t\tssh.KeyExchangeCurve25519,\n\t\tssh.KeyExchangeECDHP256,\n\t},\n}\n", []string{"go-x-ssh-kex-classic"}, model.LevelCritical},
	{"go x ssh weak cipher", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\nc.Ciphers = []string{ssh.InsecureCipherTripleDESCBC}\n", []string{"go-x-ssh-weak-cipher"}, model.LevelHigh},
	{"go x ssh md5 fingerprint", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\nfmt.Println(ssh.FingerprintLegacyMD5(k))\n", []string{"go-x-ssh-md5-fingerprint"}, model.LevelInfo},
	{"go x ssh sha256 fingerprint is fine", "a.go", "go", "import \"golang.org/x/crypto/ssh\"\nfmt.Println(ssh.FingerprintSHA256(k))\n", nil, ""},
	{"go x nacl box", "a.go", "go", "import \"golang.org/x/crypto/nacl/box\"\npub, priv, _ := box.GenerateKey(rand.Reader)\n", []string{"go-x-nacl-box"}, model.LevelCritical},
	{"go x nacl secretbox is fine", "a.go", "go", "import \"golang.org/x/crypto/nacl/secretbox\"\nout := secretbox.Seal(nil, msg, &nonce, &key)\n", nil, ""},
	{"go x nacl sign", "a.go", "go", "import \"golang.org/x/crypto/nacl/sign\"\nsm := sign.Sign(nil, msg, priv)\n", []string{"go-x-nacl-sign"}, model.LevelCritical},
	{"go circl ed448", "a.go", "go", "import \"github.com/cloudflare/circl/sign/ed448\"\npub, priv, _ := ed448.GenerateKey(rand.Reader)\n", []string{"go-circl-ed448"}, model.LevelCritical},
	{"go circl ed25519", "a.go", "go", "import \"github.com/cloudflare/circl/sign/ed25519\"\nsig := ed25519.Sign(priv, msg)\n", []string{"go-circl-ed25519"}, model.LevelCritical},
	{"go stdlib ed25519 next to circl ed448", "a.go", "go", "import (\n\t\"crypto/ed25519\"\n\t\"github.com/cloudflare/circl/sign/ed448\"\n)\nsig := ed25519.Sign(priv, msg)\n", []string{"go-ed25519"}, model.LevelCritical},
	{"go circl x448", "a.go", "go", "import \"github.com/cloudflare/circl/dh/x448\"\nx448.KeyGen(&pub, &secret)\n", []string{"go-circl-xdh"}, model.LevelCritical},
	{"go circl hybrid kem", "a.go", "go", "import \"github.com/cloudflare/circl/kem/hybrid\"\nscheme := hybrid.X25519MLKEM768()\n", []string{"go-circl-hybrid-kem"}, model.LevelMedium},
	{"go circl kyber hybrid", "a.go", "go", "import \"github.com/cloudflare/circl/kem/hybrid\"\nscheme := hybrid.Kyber768X25519()\n", []string{"go-circl-kyber-hybrid"}, model.LevelMedium},
	{"go tink ml-dsa-65", "a.go", "go", "import (\n\t\"github.com/tink-crypto/tink-go/v2/signature/mldsa\"\n)\nparams, _ := mldsa.NewParameters(mldsa.MLDSA65, mldsa.VariantTink)\n", []string{"go-tink-mldsa-below-cnsa2"}, model.LevelMedium},
	{"go tink ml-dsa-87", "a.go", "go", "import \"github.com/tink-crypto/tink-go/v2/signature/mldsa\"\nparams, _ := mldsa.NewParameters(mldsa.MLDSA87, mldsa.VariantNoPrefix)\n", []string{"go-tink-mldsa-87"}, model.LevelOK},

	//java
	{"java javadoc", "A.java", "java", "import java.security.*;\n/**\n * Older releases used MessageDigest.getInstance(\"MD5\") here.\n */\nclass A {}\n", nil, ""},
	{"java certificate thumbprint", "A.java", "java", "import java.security.*;\nthis.thumbprint = MessageDigest.getInstance(\"SHA-1\").digest(cert.getEncoded());\n", []string{"java-weak-hash"}, "info"},
	{"java short name", "A.java", "java", "import org.apache.commons.codec.digest.DigestUtils;\nString s = DigestUtils.sha1Hex(name).substring(0, 8);\n", []string{"java-commons-codec-weak-hash"}, "info"},
	{"java fingerprint for a signature", "A.java", "java", "import java.security.*;\nbyte[] signFingerprint = MessageDigest.getInstance(\"SHA-1\").digest(cert.getEncoded());\n", []string{"java-weak-hash"}, "high"},
	{"java plain sha1", "A.java", "java", "import java.security.*;\nbyte[] h = MessageDigest.getInstance(\"SHA-1\").digest(data);\n", []string{"java-weak-hash"}, "high"},

	//javascript
	{"js elliptic", "a.js", "javascript", "const EC = require('elliptic').ec;\nconst ec = new EC('secp256k1');\n", []string{"js-elliptic"}, model.LevelCritical},
	{"js forge rsa", "a.js", "javascript", "const forge = require('node-forge');\nconst kp = forge.pki.rsa.generateKeyPair({bits: 2048});\n", []string{"js-node-forge-rsa"}, model.LevelCritical},
	{"js tweetnacl", "a.js", "javascript", "const nacl = require('tweetnacl');\nconst kp = nacl.box.keyPair();\n", []string{"js-tweetnacl"}, model.LevelCritical},
	{"js jsrsasign rsa", "a.js", "javascript", "const rs = require('jsrsasign');\nconst kp = rs.KEYUTIL.generateKeypair(\"RSA\", 2048);\n", []string{"js-jsrsasign"}, model.LevelCritical},
	{"js jsrsasign jws", "a.js", "javascript", "import { KJUR } from 'jsrsasign';\nconst t = KJUR.jws.JWS.sign('ES256', header, payload, key);\n", []string{"js-jsrsasign"}, model.LevelCritical},
	{"js node-rsa", "a.js", "javascript", "const NodeRSA = require('node-rsa');\nconst key = new NodeRSA({b: 2048});\n", []string{"js-node-rsa"}, model.LevelCritical},
	{"js openpgp default key", "a.mjs", "javascript", "import * as openpgp from 'openpgp';\nconst { privateKey } = await openpgp.generateKey({ userIDs: [{ name: 'a' }] });\n", []string{"js-openpgp-classic-key"}, model.LevelCritical},
	{"js openpgp pqc key", "a.mjs", "javascript", "import * as openpgp from 'openpgp';\nconst k = await openpgp.generateKey({ type: 'pqc', userIDs: [{ name: 'a' }] });\n", nil, ""},
	{"js webcrypto generateKey is not openpgp", "a.mjs", "javascript", "import * as openpgp from 'openpgp';\nconst k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);\n", nil, ""},
	{"js ssh2 keygen", "a.js", "javascript", "const { utils } = require('ssh2');\nconst kp = utils.generateKeyPairSync('rsa', { bits: 2048 });\n", []string{"js-ssh2-classic-key"}, model.LevelCritical},
	{"js selfsigned", "a.js", "javascript", "const selfsigned = require('selfsigned');\nconst pems = selfsigned.generate(attrs, { keySize: 2048, days: 365 });\n", []string{"js-selfsigned"}, model.LevelCritical},
	{"js own generate function is not selfsigned", "a.js", "javascript", "const selfsigned = require('selfsigned');\nfunction generate(opts) { return opts; }\n", nil, ""},
	{"js libsodium box", "a.js", "javascript", "const sodium = require('libsodium-wrappers');\nawait sodium.ready;\nconst kp = sodium.crypto_box_keypair();\n", []string{"js-libsodium-classic"}, model.LevelCritical},
	{"js libsodium wrapper method definition", "a.js", "javascript", "const sodium = require('libsodium-wrappers');\nclass W {\n  async crypto_box_seal(plaintext, pk) {\n    return 1;\n  }\n}\n", nil, ""},
	{"js libsodium secretbox is fine", "a.js", "javascript", "const sodium = require('libsodium-wrappers');\nconst c = sodium.crypto_secretbox_easy(msg, nonce, key);\n", nil, ""},
	{"js jwe rsa-oaep", "a.ts", "javascript", "import { CompactEncrypt } from 'jose';\nconst jwe = await new CompactEncrypt(data).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(pub);\n", []string{"js-jwe-classic-key"}, model.LevelCritical},
	{"js jwe direct key is fine", "a.ts", "javascript", "import { CompactEncrypt } from 'jose';\nconst jwe = await new CompactEncrypt(data).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).encrypt(secret);\n", nil, ""},
	{"js glob string is not a comment", "a.js", "javascript", "const crypto = require('crypto');\nconst glob = \"src/**/*.js\";\nconst h = crypto.createHash('md5');\n", []string{"js-node-weak-hash"}, ""},

	//php
	{"php openssl dsa", "a.php", "php", "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DSA]);\n", []string{"php-openssl-dh-dsa"}, model.LevelCritical},
	{"php defined check", "a.php", "php", "<?php\nif (defined('OPENSSL_KEYTYPE_DSA')) { echo 1; }\n", nil, ""},
	{"php phpseclib 3des", "a.php", "php", "<?php\nuse phpseclib3\\Crypt\\TripleDES;\n$c = new TripleDES('cbc');\n", []string{"php-phpseclib-weak"}, model.LevelHigh},

	//python
	{"py dsa", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric import dsa\nk = dsa.generate_private_key(key_size=2048)\n", []string{"py-cryptography-dsa"}, model.LevelHigh},
	{"py rsa oaep with an existing key", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric import padding, rsa\nct = pub.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))\n", []string{"py-cryptography-rsa-padding"}, model.LevelCritical},
	{"py pycryptodome pkcs1_15", "a.py", "python", "from Crypto.Signature import pkcs1_15\nsig = pkcs1_15.new(key).sign(h)\n", []string{"py-pycryptodome-rsa-use"}, model.LevelCritical},
	{"py pycryptodome oaep", "a.py", "python", "from Crypto.Cipher import PKCS1_OAEP\nc = PKCS1_OAEP.new(key)\n", []string{"py-pycryptodome-rsa-use"}, model.LevelCritical},
	{"py pycryptodome dss", "a.py", "python", "from Crypto.Signature import DSS\ns = DSS.new(key, 'fips-186-3')\n", []string{"py-pycryptodome-dss"}, model.LevelCritical},
	{"py ssl ecdh curve", "a.py", "python", "import ssl\nctx.set_ecdh_curve(\"prime256v1\")\n", []string{"py-ssl-ecdh-curve"}, model.LevelCritical},
	{"py hashlib getattr sha1", "a.py", "python", "import hashlib\nh = getattr(hashlib, \"sha1\")(data)\n", []string{"py-hashlib-sha1"}, "high"},
	{"py hashlib partial md5", "a.py", "python", "import functools\nimport hashlib\nf = functools.partial(hashlib.new, 'md5')\n", []string{"py-hashlib-md5"}, "high"},
	{"py hashlib getattr sha256 is fine", "a.py", "python", "import hashlib\nh = getattr(hashlib, \"sha256\")(data)\n", nil, ""},
	{"py paramiko rsa", "a.py", "python", "import paramiko\nk = paramiko.RSAKey.generate(bits=3072)\n", []string{"py-paramiko-classic-key"}, model.LevelCritical},

	//ruby
	{"ruby dh", "a.rb", "ruby", "require 'openssl'\ndh = OpenSSL::PKey::DH.new(2048)\n", []string{"ruby-openssl-dh-dsa"}, model.LevelCritical},
	{"ruby ecdh dh_compute_key", "token.rb", "ruby", "require 'openssl'\nkey = OpenSSL::PKey::EC.new(pem)\npoint = OpenSSL::PKey::EC::Point.new(group, bn)\nsecret = key.dh_compute_key(point)\n", []string{"ruby-openssl-ec-ecx", "ruby-openssl-key-agreement"}, model.LevelCritical},
	{"ruby pkey derive", "a.rb", "ruby", "require 'openssl'\nalice = OpenSSL::PKey.read(pem)\nshared = alice.derive(bob_pub)\n", []string{"ruby-openssl-key-agreement"}, model.LevelCritical},
	{"ruby dh compute_key", "a.rb", "ruby", "require 'openssl'\ndh = OpenSSL::PKey::DH.new(params)\nz = dh.compute_key(peer.pub_key)\n", []string{"ruby-openssl-dh-dsa", "ruby-openssl-key-agreement"}, model.LevelCritical},
	{"ruby dh compute_key hash arg", "a.rb", "ruby", "require 'openssl'\nx = OpenSSL::PKey.read(pem)\nz = OpenSSL::BN.new(dh.compute_key(result[:server_dh_pubkey]), 2)\n", []string{"ruby-openssl-key-agreement"}, model.LevelCritical},
	{"ruby hybrid mlkem x25519 half", "a.rb", "ruby", "require 'openssl'\npk = OpenSSL::PKey.new_raw_public_key(X25519, b)\ns = digest(ecdh.mlkem.decapsulate(ct) + ecdh.x25519.derive(pk))\n", nil, ""},
	{"ruby derive without pkey", "a.rb", "ruby", "require 'openssl'\nchild = master.derive(index)\nkey = generator.derive(\"m/44'/0'\")\n", nil, ""},
	{"ruby derive literal or two args", "a.rb", "ruby", "require 'openssl'\nk = OpenSSL::PKey::EC.generate('prime256v1')\nchild = node.derive(0)\nchild = node.derive(i, true)\npath = keys.derive(\"m/0\")\n", []string{"ruby-openssl-ec-ecx"}, model.LevelCritical},
	{"ruby avatar color", "a.rb", "ruby", "require 'digest'\nDigest::MD5.hexdigest(username)[0...15].to_i(16) % COLORS.length\n", []string{"ruby-weak-hash"}, "info"},
	{"ruby cache key", "a.rb", "ruby", "require 'digest'\n@@cache_key = Digest::SHA1.hexdigest(cache_key + name)[0..10]\n", []string{"ruby-weak-hash"}, "info"},
	{"ruby short hash of a token", "a.rb", "ruby", "require 'digest'\nid = Digest::SHA1.hexdigest(api_token)[0..10]\n", []string{"ruby-weak-hash"}, "high"},
	{"ruby plain sha1", "a.rb", "ruby", "require 'digest'\nsha = Digest::SHA1.hexdigest(url)\n", []string{"ruby-weak-hash"}, "high"},
	{"ruby class comparison", "a.rb", "ruby", "require 'openssl'\nif hash_class == Digest::MD5 || hash_class == OpenSSL::Digest::MD5\n", nil, ""},
	{"ruby error text", "a.rb", "ruby", "require 'openssl'\nraise ArgumentError, \"Expected OpenSSL::Digest::SHA1, got #{k}.\"\n", nil, ""},
	{"ruby compare to a computed md5", "a.rb", "ruby", "require 'digest'\nok = expected == Digest::MD5.hexdigest(body)\n", []string{"ruby-weak-hash"}, "high"},
	{"ruby raise after computing", "a.rb", "ruby", "require 'digest'\nraise BadSum unless Digest::MD5.hexdigest(body) == sum\n", []string{"ruby-weak-hash"}, "high"},
	{"ruby name-based uuid", "a.rb", "ruby", "require 'openssl'\nuuid_from_hash(OpenSSL::Digest::SHA1, uuid_namespace, name)\n", []string{"ruby-weak-hash"}, "info"},

	//rust
	{"rust dsa", "a.rs", "rust", "use dsa::{Components, SigningKey};\nlet c = dsa::Components::generate(&mut rng, dsa::KeySize::DSA_2048_256);\n", []string{"rust-dsa"}, model.LevelHigh},
	{"rust native-tls 1.0", "a.rs", "rust", "use native_tls::{Protocol, TlsConnector};\nlet c = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10)).build()?;\n", []string{"rust-native-tls-old"}, model.LevelHigh},
	{"rust openssl dsa", "a.rs", "rust", "use openssl::dsa::Dsa;\nlet k = Dsa::generate(2048)?;\n", []string{"rust-openssl-dh-dsa"}, model.LevelCritical},
	{"rust openssl ec", "a.rs", "rust", "use openssl::ec::EcKey;\nlet k = EcKey::generate(&group)?;\n", []string{"rust-openssl-ec"}, model.LevelCritical},
	{"rust openssl ed25519", "a.rs", "rust", "use openssl::pkey::PKey;\nlet k = PKey::generate_ed25519()?;\n", []string{"rust-openssl-ecx"}, model.LevelCritical},
	{"rust openssl mldsa65", "a.rs", "rust", "use openssl::pkey::PKey;\nlet k = PKey::from_name(\"ML-DSA-65\")?;\n", []string{"rust-openssl-pq-below-cnsa2"}, model.LevelMedium},
	{"rust openssl 3des", "a.rs", "rust", "use openssl::symm::Cipher;\nlet c = Cipher::des_ede3_cbc();\n", []string{"rust-openssl-weak-cipher"}, model.LevelHigh},
	{"rust openssl sha1", "a.rs", "rust", "use openssl::hash::MessageDigest;\nlet d = MessageDigest::sha1();\n", []string{"rust-openssl-weak-hash"}, model.LevelHigh},
	{"rust oqs mlkem768", "a.rs", "rust", "use oqs::kem;\nlet k = kem::Kem::new(kem::Algorithm::MlKem768)?;\n", []string{"rust-oqs-below-cnsa2"}, model.LevelMedium},
	{"rust pqcrypto mlkem1024", "a.rs", "rust", "use pqcrypto::kem::mlkem1024;\nlet (pk, sk) = mlkem1024::keypair();\n", []string{"rust-pqcrypto-cnsa2"}, model.LevelOK},
	{"rust pqcrypto kyber", "a.rs", "rust", "use pqcrypto::kem::kyber768;\nlet (pk, sk) = kyber768::keypair();\n", []string{"rust-pqcrypto-kyber"}, model.LevelMedium},
	{"rust ring ecdsa", "a.rs", "rust", "use ring::signature;\nlet kp = signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)?;\n", []string{"rust-ring-ecdsa"}, model.LevelCritical},
	{"rust ring ed25519", "a.rs", "rust", "use ring::signature;\nlet doc = signature::Ed25519KeyPair::generate_pkcs8(&rng)?;\n", []string{"rust-ring-ed25519"}, model.LevelCritical},
	{"rust ring rsa", "a.rs", "rust", "use ring::signature;\nlet kp = signature::RsaKeyPair::from_pkcs8(&der)?;\n", []string{"rust-ring-rsa"}, model.LevelCritical},
	{"rust ring sha1", "a.rs", "rust", "use ring::digest;\nlet d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b);\n", []string{"rust-ring-weak-hash"}, model.LevelHigh},
	{"rust rustls x25519mlkem768", "a.rs", "rust", "use rustls::NamedGroup;\nlet g = NamedGroup::X25519MLKEM768;\n", []string{"rust-rustls-pq-below-cnsa2"}, model.LevelMedium},
	{"rust rustls tls12 only", "a.rs", "rust", "use rustls::ClientConfig;\nlet c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]);\n", []string{"rust-rustls-tls12-only"}, model.LevelCritical},
	{"rust rustls tls13", "a.rs", "rust", "use rustls::ClientConfig;\nlet c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);\n", nil, ""},
	{"rust 3des", "a.rs", "rust", "use des::cipher::KeyInit;\nlet c = des::TdesEde3::new(&key.into());\n", []string{"rust-weak-cipher"}, model.LevelHigh},

	//field test 2026-12-04 rules
	{"js viem account", "a.ts", "javascript", "import { privateKeyToAccount } from 'viem/accounts';\nconst acct = privateKeyToAccount(key);\n", []string{"js-evm-secp256k1"}, model.LevelCritical},
	{"js viem import only", "a.ts", "javascript", "import type { Address } from 'viem';\nconst a: Address = '0x0';\n", nil, ""},
	{"js ethers wallet", "a.js", "javascript", "const { ethers } = require('ethers');\nconst w = new ethers.Wallet(pk);\n", []string{"js-evm-secp256k1"}, ""},
	{"js noble secp256k1", "a.ts", "javascript", "import { secp256k1 } from '@noble/curves/secp256k1';\nconst sig = secp256k1.sign(msg, priv);\n", []string{"js-noble-classic"}, model.LevelCritical},
	{"js noble pq only", "a.ts", "javascript", "import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';\nconst k = ml_dsa87.keygen();\n", []string{"js-noble-pq-cnsa2"}, ""},
	{"cs jwt rsa", "a.cs", "csharp", "using Microsoft.IdentityModel.Tokens;\nvar c = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);\n", []string{"cs-jwt-classic-alg"}, model.LevelCritical},
	{"cs jwt hmac", "a.cs", "csharp", "using Microsoft.IdentityModel.Tokens;\nvar c = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);\n", nil, ""},
	{"cs cert key", "a.cs", "csharp", "using System.Security.Cryptography;\nusing var rsa = cert.GetRSAPrivateKey();\n", []string{"cs-classic-key-from-cert"}, model.LevelCritical},
	{"cs bc keygen", "a.cs", "csharp", "using Org.BouncyCastle.Crypto.Generators;\nvar g = new Ed25519KeyPairGenerator();\n", []string{"cs-bouncycastle-classic"}, model.LevelCritical},
	{"cs bc signer name", "a.cs", "csharp", "using Org.BouncyCastle.Security;\nvar s = SignerUtilities.GetSigner(\"SHA256withECDSA\");\n", []string{"cs-bouncycastle-classic"}, ""},
	{"java keyfactory", "A.java", "java", "import java.security.*;\nKeyFactory kf = KeyFactory.getInstance(\"RSA\");\n", []string{"java-keyfactory-classic"}, model.LevelCritical},
	{"java nimbus", "A.java", "java", "import com.nimbusds.jose.JWSAlgorithm;\nJWSHeader h = new JWSHeader(JWSAlgorithm.ES256);\n", []string{"java-jwt-classic-alg"}, model.LevelCritical},
	{"java jwt hmac", "A.java", "java", "import com.nimbusds.jose.JWSAlgorithm;\nJWSHeader h = new JWSHeader(JWSAlgorithm.HS256);\n", nil, ""},
	{"java bc signer", "A.java", "java", "import org.bouncycastle.crypto.signers.ECDSASigner;\nECDSASigner s = new ECDSASigner();\n", []string{"java-bouncycastle-classic"}, model.LevelCritical},
	{"go golang-jwt", "a.go", "go", "import \"github.com/golang-jwt/jwt/v5\"\nt := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)\n", []string{"go-jwt-classic-alg"}, model.LevelCritical},
	{"go jwt hmac", "a.go", "go", "import \"github.com/golang-jwt/jwt/v5\"\nt := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)\n", nil, ""},
	{"go jose es256", "a.go", "go", "import \"github.com/go-jose/go-jose/v4\"\ns, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k}, nil)\n", []string{"go-jwt-classic-alg"}, ""},
	{"go pkcs1", "a.go", "go", "import \"crypto/x509\"\nk, err := x509.ParsePKCS1PrivateKey(der)\n", []string{"go-x509-classic-key"}, model.LevelCritical},
	{"go pkcs8", "a.go", "go", "import \"crypto/x509\"\nk, err := x509.ParsePKCS8PrivateKey(der)\n", nil, ""},
	{"c falcon", "a.cpp", "c", "#include \"falcon/falcon.h\"\nint r = falcon_sign_dyn(&rng, sig, &len, FALCON_SIG_CT, sk, sklen, msg, mlen, tmp, tmplen);\n", []string{"c-falcon-sphincs"}, model.LevelMedium},
	{"c falcon declaration", "a.h", "c", "#include \"falcon.h\"\nint falcon_sign_dyn(shake256_context *rng,\n\tvoid *sig, size_t *sig_len);\n", nil, ""},
	{"c liboqs sphincs", "a.c", "c", "#include <oqs/oqs.h>\nOQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_sphincs_sha2_256f_simple);\n", []string{"c-falcon-sphincs"}, ""},
	{"c liboqs hqc", "a.c", "c", "#include <oqs/oqs.h>\nOQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_hqc_256);\n", []string{"c-hqc"}, model.LevelMedium},
	{"rust hqc-kem", "a.rs", "rust", "use hqc_kem::Hqc256;\nlet (dk, ek) = hqc_kem::Hqc256::generate(&mut rng);\n", []string{"rust-hqc", "rust-hqc"}, model.LevelMedium},
	{"rust pqcrypto hqc", "a.rs", "rust", "use pqcrypto_hqc::hqc128;\nlet (pk, sk) = hqc128::keypair();\n", []string{"rust-hqc"}, model.LevelMedium},
	{"java bc hqc", "A.java", "java", "import org.bouncycastle.pqc.crypto.hqc.*;\nHQCKeyPairGenerator g = new HQCKeyPairGenerator();\n", []string{"java-hqc"}, model.LevelMedium},
	{"python oqs hqc", "a.py", "python", "import oqs\nkem = oqs.KeyEncapsulation(\"HQC-192\")\n", []string{"py-hqc"}, model.LevelMedium},
	{"python hqc without oqs", "a.py", "python", "name = \"HQC-192\"\n", nil, ""},
	{"go liboqs hqc", "a.go", "go", "import \"github.com/open-quantum-safe/liboqs-go/oqs\"\nfunc f() { k := oqs.KeyEncapsulation{}; k.Init(\"HQC-128\", nil) }\n", []string{"go-hqc"}, model.LevelMedium},
	{"go godebug weak", "a.go", "go", "//go:debug rsa1024min=0\npackage main\n", []string{"go-godebug-weak"}, model.LevelHigh},
	{"go godebug strong", "a.go", "go", "//go:debug rsa1024min=1\npackage main\n", nil, ""},
	{"mbedtls rsa floor", "a.c", "c", "static const mbedtls_x509_crt_profile p = {\n  .rsa_min_bitlen = 1024,\n};\n", []string{"c-mbedtls-rsa-floor"}, model.LevelHigh},
	{"mbedtls rsa floor ok", "a.c", "c", "  .rsa_min_bitlen = 2048,\n", nil, ""},
	{"wolfssl rsa floor", "a.c", "c", "#define WOLFSSL_MIN_RSA_BITS 1024\nwolfSSL_CTX_SetMinRsaKey_Sz(ctx, 512);\nwolfSSL_CTX_SetMinRsaKey_Sz(ctx, 2048);\n", []string{"c-wolfssl-rsa-floor", "c-wolfssl-rsa-floor"}, model.LevelHigh},
	{"openssl seclevel 0", "a.c", "c", "#include <openssl/ssl.h>\nSSL_CTX_set_security_level(ctx, 0);\nSSL_CTX_set_cipher_list(ctx, \"DEFAULT:@SECLEVEL=0\");\nSSL_CTX_set_security_level(ctx, 2);\n", []string{"c-openssl-seclevel-0", "c-openssl-seclevel-0"}, model.LevelHigh},
	{"java rsa floor lowered", "java.security", "conf", "jdk.certpath.disabledAlgorithms=MD2, MD5, \\\n    RSA keySize < 512, DSA keySize < 1024\n", []string{"conf-java-rsa-floor-lowered"}, model.LevelHigh},
	{"java rsa floor default", "java.security", "conf", "jdk.certpath.disabledAlgorithms=MD2, MD5, \\\n    RSA keySize < 1024, DSA keySize < 1024\n", nil, ""},
	{"py seclevel 0", "a.py", "python", "import ssl\nctx = ssl.create_default_context()\nctx.set_ciphers('DEFAULT:@SECLEVEL=0')\nctx.set_ciphers('DEFAULT:@SECLEVEL=2')\n", []string{"py-openssl-seclevel-0"}, model.LevelHigh},
	{"ruby seclevel 0", "a.rb", "ruby", "require 'openssl'\nctx = OpenSSL::SSL::SSLContext.new\nctx.security_level = 0\nctx.ciphers = \"DEFAULT@SECLEVEL=0\"\nctx.security_level = 2\n", []string{"ruby-openssl-seclevel-0", "ruby-openssl-seclevel-0"}, model.LevelHigh},
	{"js seclevel 0", "a.js", "javascript", "const tls = require('tls');\ntls.connect({ host, ciphers: `DEFAULT@SECLEVEL=0` });\n", []string{"js-openssl-seclevel-0"}, model.LevelHigh},
	{"php seclevel 0", "a.php", "php", "<?php\n$ctx = stream_context_create(['ssl' => ['security_level' => 0]]);\ncurl_setopt($ch, CURLOPT_SSL_CIPHER_LIST, 'DEFAULT@SECLEVEL=0');\n", []string{"php-openssl-seclevel-0", "php-openssl-seclevel-0"}, model.LevelHigh},
	{"rust seclevel 0", "a.rs", "rust", "use openssl::ssl::SslContextBuilder;\nbuilder.set_security_level(0);\nbuilder.set_security_level(2);\n", []string{"rust-openssl-seclevel-0"}, model.LevelHigh},
	{"shell seclevel 0", "a.sh", "shell", "curl --ciphers DEFAULT@SECLEVEL=0 https://old.example\nopenssl s_client -connect old.example:443 -cipher 'DEFAULT:@SECLEVEL=0'\ncurl https://new.example\n", []string{"shell-openssl-seclevel-0", "shell-openssl-seclevel-0"}, model.LevelHigh},
	{"nginx seclevel 0", "nginx.conf", "conf", "ssl_ciphers 'HIGH:!aNULL:@SECLEVEL=0';\n", []string{"conf-openssl-seclevel-0"}, model.LevelHigh},
	{"apache seclevel 0", "ssl.conf", "conf", "SSLCipherSuite DEFAULT@SECLEVEL=0\n", []string{"conf-openssl-seclevel-0"}, model.LevelHigh},
	{"c secp256k1", "a.c", "c", "#include <secp256k1.h>\nsecp256k1_ecdsa_sign(ctx, &sig, msg32, seckey, NULL, NULL);\n", []string{"c-secp256k1"}, model.LevelCritical},

	//swift
	{"swift rsa", "a.swift", "swift", "import _CryptoExtras\nlet k = try _RSA.Signing.PrivateKey(keySize: .bits2048)\n", []string{"swift-cryptokit-rsa"}, model.LevelCritical},
	{"swift jwt ecdsa", "a.swift", "swift", "import JWTKit\nawait keys.add(ecdsa: key)\n", []string{"swift-jwt-classic-alg"}, model.LevelCritical},
	{"swift sec ec", "a.swift", "swift", "import Security\nlet attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom]\n", []string{"swift-sec-ec"}, model.LevelCritical},
}

func TestSuppressionForms(t *testing.T) {
	set := builtinSet(t)
	src := "import hashlib\n" +
		"a = hashlib.md5(b'a')  # qshift:ignore py-hashlib-md5 etag\n" +
		"b = hashlib.md5(b'b')\n" +
		"c = hashlib.md5(b'c')  # qshift:ignore py-hashlib-sha1,py-hashlib-md5 cache keys\n" +
		"# qshift:ignore py-hashlib-md5 checksum of a download\n" +
		"d = hashlib.md5(b'd')\n"
	got := map[int]bool{}
	for _, f := range ScanFile("a.py", "python", []byte(src), set.ForLanguage("python")) {
		got[f.Location.Line] = f.Suppressed
	}
	want := map[int]bool{2: true, 3: false, 4: true, 6: true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("suppressed by line %v, want %v", got, want)
	}
	warn := suppressionWarnings("a.py", SplitLines([]byte("x = 1  # qshift:ignore py-hashlib-mdd5 typo\n# qshift:ignore py-hashlib-md5\n# qshift:ignore * all of it\n")), set)
	if len(warn) != 2 || !strings.Contains(warn[0], `unknown rule "py-hashlib-mdd5"`) || !strings.Contains(warn[1], "a.py:2: qshift:ignore py-hashlib-md5 gives no reason") {
		t.Errorf("warnings %q", warn)
	}
}

func TestDecodeAndSnippet(t *testing.T) {
	utf16le := []byte{0xff, 0xfe, 'm', 0, 'd', 0, '5', 0, '\n', 0}
	if got := string(Decode(utf16le)); got != "md5\n" {
		t.Errorf("utf-16 decode %q", got)
	}
	if got := string(Decode([]byte("\xef\xbb\xbfimport ssl"))); got != "import ssl" {
		t.Errorf("bom %q", got)
	}
	long := strings.Repeat("a", maxSnippetChars-1) + "é"
	s := Snippet(long)
	if !utf8.ValidString(s) || !strings.HasSuffix(s, "...") {
		t.Errorf("snippet cut inside a character: %q", s[len(s)-6:])
	}
}

func TestBOMFirstLine(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte("\xef\xbb\xbfimport hashlib\nhashlib.md5(b'x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	u16 := []byte{0xff, 0xfe}
	for _, r := range "import hashlib\nhashlib.md5(b'x')\n" {
		u16 = append(u16, byte(r), 0)
	}
	if err := os.WriteFile(filepath.Join(root, "b.py"), u16, 0o644); err != nil {
		t.Fatal(err)
	}
	findings, files, err := Scan(root, builtinSet(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if files != 2 || len(findings) != 2 {
		t.Errorf("files %d, findings %d", files, len(findings))
	}
}

func TestLanguagesMatchRules(t *testing.T) {
	scanned := map[string]bool{ConfLanguage: true, K8sLanguage: true}
	for _, l := range extLang {
		scanned[l] = true
	}
	for _, l := range rules.Languages {
		if !scanned[l] || langNames[l] == "" || lineComment[l] == nil {
			t.Errorf("rule language %s: no files, display name or comment syntax", l)
		}
		delete(scanned, l)
	}
	for l := range scanned {
		t.Errorf("language %s has files but is not a rule language", l)
	}
}

func TestConstants(t *testing.T) {
	set := builtinSet(t)
	cases := []struct {
		name, file, lang, src string
		want                  []string
		size                  int
	}{
		{"py hash constant", "a.py", "python", "import hashlib\nHASH_ALG = \"sha1\"\nh = hashlib.new(HASH_ALG)\n", []string{"py-hashlib-sha1"}, 0},
		{"java dsa constant", "A.java", "java", "import java.security.KeyPairGenerator;\nprivate static final String KEY_ALG = \"DSA\";\nprivate static final int KEY_BITS = 1024;\nKeyPairGenerator kpg = KeyPairGenerator.getInstance(KEY_ALG);\nkpg.initialize(KEY_BITS);\n", []string{"java-keypair-classic"}, 1024},
		{"assigned twice", "a.py", "python", "import hashlib\nALG = \"sha1\"\nALG = \"sha256\"\nh = hashlib.new(ALG)\n", nil, 0},
		{"py import alias", "a.py", "python", "from cryptography.hazmat.primitives.asymmetric import rsa as kp\nKEY_BITS = 1024\nk = kp.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n", []string{"py-cryptography-rsa-keygen"}, 1024},
		{"py env default", "a.py", "python", "import os\nfrom cryptography.hazmat.primitives import hashes\nDIGEST_NAME = os.environ.get(\"APP_DIGEST\", \"SHA1\")\nh = hashes.Hash(getattr(hashes, DIGEST_NAME)())\n", []string{"py-cryptography-weak-hash"}, 0},
		{"ts object property", "a.ts", "javascript", "import { createCipheriv } from \"node:crypto\";\nconst CIPHERS = {\n  legacyPinBlock: \"des-ede3-cbc\",\n} as const;\nconst c = createCipheriv(CIPHERS.legacyPinBlock, k, iv);\n", []string{"js-node-weak-cipher"}, 0},
		{"js env default", "a.js", "javascript", "const crypto = require('crypto');\nconst ALG = process.env.HASH_ALG || 'md5';\nconst h = crypto.createHash(ALG);\n", []string{"js-node-weak-hash"}, 0},
		{"c const pointer", "a.c", "c", "#include <openssl/evp.h>\nstatic const char *const policy_obj = \"DES-EDE3-CBC\";\nEVP_CIPHER *c = EVP_CIPHER_fetch(NULL, policy_obj, NULL);\n", []string{"c-openssl-weak-cipher"}, 0},
		{"cs const name", "a.cs", "csharp", "using System.Security.Cryptography;\nclass P {\n    const string Fingerprint = \"SHA1\";\n    void M() { using var h = IncrementalHash.CreateHash(new HashAlgorithmName(Fingerprint)); }\n}\n", []string{"cs-weak-hash"}, 0},
	}
	for _, c := range cases {
		got := ScanFile(c.file, c.lang, []byte(c.src), set.ForLanguage(c.lang))
		var ids []string
		for _, f := range got {
			ids = append(ids, f.RuleID)
			if c.size > 0 && f.KeySize != c.size {
				t.Errorf("%s: key size %d, want %d", c.name, f.KeySize, c.size)
			}
			if strings.Contains(f.Snippet, "\"") && !strings.Contains(c.src, f.Snippet) {
				t.Errorf("%s: snippet %q is not from the file", c.name, f.Snippet)
			}
		}
		if strings.Join(ids, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: rules %v, want %v", c.name, ids, c.want)
		}
	}
}

func TestDeadCodeLines(t *testing.T) {
	src := []string{
		"#if 0",            //0 directive
		"md5();",           //1 dead
		"#if X",            //2 nested, still dead
		"md5();",           //3 dead
		"#endif",           //4
		"#elif HAVE_SHA",   //5 depends on the build
		"sha();",           //6 code
		"#else",            //7
		"none();",          //8 code: the #elif may not hold
		"#endif",           //9
		"#if 1",            //10
		"a();",             //11 code
		"#elifdef Y",       //12 never reached
		"b();",             //13 dead
		"#else",            //14
		"c();",             //15 dead
		"#endif",           //16
		"/*",               //17 block comment
		"#if 0",            //18 inside the comment: not a directive
		"*/",               //19
		"d();",             //20 code
		"#  if false // x", //21
		"e();",             //22 dead
		"#  endif",         //23
		"f();",             //24 code
	}
	want := []bool{true, true, true, true, true, true, false, true, false, true, true, false, true, true, true, true, true, true, true, true, false, true, true, true, false}
	got := commentLines("c", src)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d %q: comment %v, want %v", i, src[i], got[i], want[i])
		}
	}
}

func TestLuaCommentLines(t *testing.T) {
	src := []string{
		"--[==[",                         //0 opens level 2
		"t[a[1]] = 1",                    //1 ]] does not close level 2
		"local k = pkey.new()",           //2 still comment
		"]==]",                           //3 closes
		"local x = 1 --[[ off",           //4 code, opens a block
		"pkey.new()",                     //5 comment
		"]] local k = pkey.new()",        //6 code after the close
		"--[[ note ]] local y = 2",       //7 code after a one-line block
		"-- plain comment",               //8
		"",                               //9 empty: not a comment
		`local s = "--[[ not a comment"`, //10
		"local z = 3",                    //11 code: the string above opened nothing
	}
	want := []bool{true, true, true, true, false, true, false, false, true, false, false, false}
	got := commentLines("lua", src)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d %q: comment %v, want %v", i, src[i], got[i], want[i])
		}
	}
}

func TestTLSSettingsFiles(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"traefik/dynamic.yml":  "tls:\n  options:\n    default:\n      minVersion: VersionTLS10\n      curvePreferences:\n        - CurveP521\n",
		"traefik/dynamic.toml": "[tls.options.default]\n  minVersion = \"VersionTLS11\"\n",
		"envoy.yaml":           "common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_0\n",
		"ios/App-Info.plist":   "<key>NSExceptionMinimumTLSVersion</key>\n<string>TLSv1.0</string>\n",
		"pyproject.toml":       "[tool.x]\nminVersion = \"3.9\"\n",
		"Info.plist":           "<key>CFBundleName</key>\n<string>TLSv1.0</string>\n",
		"values.yaml":          "minVersion: 3\n",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	shown := map[string]int{}
	findings, n, err := Scan(root, builtinSet(t), Options{OnFile: func(l string) { shown[l]++ }})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, f.Location.Path+" "+f.RuleID)
	}
	want := "envoy.yaml k8s-proxy-tls-old,ios/App-Info.plist conf-plist-tls-old,traefik/dynamic.toml conf-traefik-tls-old,traefik/dynamic.yml k8s-tls-old,traefik/dynamic.yml k8s-proxy-groups-no-pq"
	if n != 4 || shown["Server config"] != 4 || strings.Join(got, ",") != want {
		t.Errorf("files %d, shown %v, findings %v", n, shown, got)
	}
}

func TestJenkinsfileNames(t *testing.T) {
	for name, want := range map[string]string{"Jenkinsfile": ShellLanguage, "ci/Jenkinsfile.release": ShellLanguage, "deploy.jenkinsfile": ShellLanguage,
		"Jenkinsfile.md": "", "jenkinsfile-guide.md": ""} {
		if got := LanguageOf(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
