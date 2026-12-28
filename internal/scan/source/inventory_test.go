package source

import (
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func inventorySet(t *testing.T) *rules.Set {
	t.Helper()
	rs, err := rules.LoadInventory(rulefiles.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// inventoryCases want "rule-id algorithm" per listed item, in order
var inventoryCases = []ruleCase{
	{"python digest variable", "a.py", "python", "import hashlib as h\nimport hmac\ndigest = h.sha256(p).hexdigest()\nm = hmac.new(k, d, digestmod=h.sha256)\nm = make(\n    digestmod=h.sha512,\n)\n", []string{"inv-py-hashlib SHA-256", "inv-py-hmac HMAC-SHA256"}, ""},
	{"c psa and mbedtls", "a.c", "c", "#include \"meter.h\"\npsa_set_key_type(&a, PSA_KEY_TYPE_AES);\npsa_aead_encrypt(id, PSA_ALG_CCM, n, sizeof(n));\npsa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));\nstatic const int s[] = { MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256 };\ninfo = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);\n", []string{"inv-c-psa-aes AES", "inv-c-psa-aes AES", "inv-c-psa-hkdf HKDF", "inv-c-psa ChaCha20-Poly1305", "inv-c-psa SHA-256", "inv-c-psa AES-128-ECB"}, ""},
	{"c windows", "a.c", "c", "#include \"vault.h\"\nBCryptOpenAlgorithmProvider(&p, BCRYPT_AES_ALGORITHM, NULL, 0);\nBCryptOpenAlgorithmProvider(&p, BCRYPT_SHA256_ALGORITHM, NULL, 0);\nCryptGenKey(prov, CALG_AES_256, 0, &k);\nCryptCreateHash(prov, CALG_SHA_512, 0, 0, &h);\n", []string{"inv-c-windows-aes AES", "inv-c-windows-sha2 SHA-256", "inv-c-windows-aes AES-256", "inv-c-windows-sha2 SHA-512"}, ""},
	{"c++ botan by name", "a.cpp", "c", "#include <botan/aead.h>\nauto a = Botan::AEAD_Mode::create_or_throw(\"ChaCha20Poly1305\", d);\nauto b = Botan::AEAD_Mode::create(\"AES-256/GCM\", d);\nauto f = Botan::PasswordHashFamily::create_or_throw(\"Argon2id\");\n", []string{"inv-c-botan ChaCha20-Poly1305", "inv-c-botan AES-256-GCM", "inv-c-botan-argon2 Argon2"}, ""},
	{"csharp bouncycastle chacha", "a.cs", "csharp", "using Org.BouncyCastle.Crypto;\nvar a = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();\n", []string{"inv-cs-bc-chacha20 ChaCha20-Poly1305"}, ""},
	{"kotlin android and bouncycastle", "a.kt", "java", "import android.security.keystore.KeyProperties\nimport org.bouncycastle.crypto.modes.ChaCha20Poly1305 as BeaconCipher\nval g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, \"AndroidKeyStore\")\nval c = BeaconCipher()\n", []string{"inv-java-android-aes AES", "inv-java-bc-chacha20 ChaCha20-Poly1305"}, ""},
	{"js webcrypto aes", "a.js", "javascript", "const k = await crypto.subtle.importKey('raw', s, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);\n", []string{"inv-js-webcrypto-aes AES-GCM"}, ""},
	{"python pynacl", "a.py", "python", "import nacl.secret\nimport nacl.hash\nfrom nacl import pwhash\na = nacl.secret.Aead(k)\nb = nacl.secret.SecretBox(k)\nh = nacl.hash.blake2b(m)\np = pwhash.argon2id.str(pw)\n", []string{"inv-py-nacl-secretbox XChaCha20-Poly1305", "inv-py-nacl-xsalsa XSalsa20-Poly1305", "inv-py-nacl-hash BLAKE2b", "inv-py-nacl-argon2 Argon2"}, ""},
	{"zig std crypto", "a.zig", "zig", "const std = @import(\"std\");\nconst A = std.crypto.aead.aes_gcm.Aes256Gcm;\nconst B = std.crypto.aead.chacha_poly.XChaCha20Poly1305;\nconst H = std.crypto.hash.sha2.Sha256;\nconst M = std.crypto.auth.hmac.sha2.HmacSha256;\n", []string{"inv-zig-aes AES-GCM", "inv-zig-chacha20 XChaCha20-Poly1305", "inv-zig-hash SHA-256", "inv-zig-hmac HMAC-SHA256"}, ""},
	{"dart crypto", "a.dart", "dart", "import 'package:crypto/crypto.dart';\nimport 'package:cryptography/cryptography.dart';\nfinal h = sha256.convert(d);\nfinal m = Hmac(sha512, key);\nfinal p = Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 600000, bits: 256);\nfinal a = AesGcm.with256bits();\nfinal c = Chacha20.poly1305Aead();\nfinal w = md5.convert(d);\n",
		[]string{"inv-dart-hash SHA-256", "inv-dart-hmac HMAC-SHA512", "inv-dart-hmac HMAC-SHA256", "inv-dart-pbkdf2 PBKDF2-SHA256", "inv-dart-aes AES-256-GCM", "inv-dart-chacha20-poly1305 ChaCha20-Poly1305"}, ""},
	{"rust crypto", "main.rs", "rust", "use sha2::{Digest, Sha256, Sha512_256};\nuse hmac::{Hmac, Mac};\nuse aes_gcm::{Aes256Gcm, KeyInit};\nuse chacha20poly1305::XChaCha20Poly1305;\nlet d = Sha256::digest(b\"x\");\nlet t = Sha512_256::new();\ntype HmacSha256 = Hmac<Sha256>;\nlet k = pbkdf2::pbkdf2_hmac_array::<Sha512, 32>(pw, salt, 600_000);\nlet h = hkdf::Hkdf::<Sha256>::new(Some(salt), ikm);\nlet a = argon2::Argon2::default();\nlet c = Aes256Gcm::new(&key);\nlet x = XChaCha20Poly1305::new(&key);\nlet cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);\nlet w = md5::compute(b\"x\");\n",
		[]string{"inv-rust-hash SHA-256", "inv-rust-hash SHA-512/256", "inv-rust-hmac HMAC-SHA256", "inv-rust-pbkdf2 PBKDF2-SHA512", "inv-rust-hkdf HKDF", "inv-rust-argon2 Argon2", "inv-rust-aes AES-256-GCM", "inv-rust-chacha20-poly1305 XChaCha20-Poly1305", "inv-rust-tls TLS 1.3"}, ""},
	{"rust ring and openssl", "lib.rs", "rust", "use ring::{aead, digest, hmac, hkdf, pbkdf2};\nuse openssl::{hash::MessageDigest, symm::Cipher, ssl::SslVersion};\nlet d = digest::digest(&digest::SHA384, data);\nlet k = hmac::Key::new(hmac::HMAC_SHA512, &raw);\npbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, n, salt, pw, &mut out);\nlet s = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);\nlet u = aead::UnboundKey::new(&aead::AES_128_GCM, &key);\nlet v = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key);\nlet m = MessageDigest::sha3_256();\nlet c = Cipher::aes_256_cbc();\nb.set_min_proto_version(Some(SslVersion::TLS1_2));\nlet x = hmac::Key::new(hmac::HMAC_SHA256, &openssl::hash::hash(MessageDigest::sha256(), b)?);\n",
		[]string{"inv-rust-hash SHA-384", "inv-rust-hmac HMAC-SHA512", "inv-rust-pbkdf2 PBKDF2-SHA256", "inv-rust-hkdf HKDF", "inv-rust-aes AES-128-GCM", "inv-rust-chacha20-poly1305 ChaCha20-Poly1305", "inv-rust-hash SHA3-256", "inv-rust-aes AES-256-CBC", "inv-rust-tls TLS 1.2", "inv-rust-hash SHA-256", "inv-rust-hmac HMAC-SHA256"}, ""},
	{"rust scrypt", "kdf.rs", "rust", "use scrypt::{scrypt, Params};\nlet p = scrypt::Params::new(17, 8, 1, 32)?;\n", []string{"inv-rust-scrypt scrypt"}, ""},
	{"php crypto", "a.php", "php", "<?php\n$h = hash('sha256', $d);\n$s = hash('sha3-512', $d);\n$b = sodium_crypto_generichash($d);\n$m = hash_hmac('sha384', $d, $k);\n$p = hash_pbkdf2('sha256', $pw, $salt, 600000, 32, true);\n$k = hash_hkdf('sha256', $ikm, 32);\n$x = password_hash($pw, PASSWORD_ARGON2ID);\n$c = openssl_encrypt($d, 'aes-256-gcm', $k, OPENSSL_RAW_DATA, $iv, $tag);\n$y = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($d, $a, $n, $k);\ncurl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3);\n$w = md5($d);\n",
		[]string{"inv-php-hash SHA-256", "inv-php-hash SHA3-512", "inv-php-blake2b BLAKE2b", "inv-php-hmac HMAC-SHA384", "inv-php-pbkdf2 PBKDF2-SHA256", "inv-php-hkdf HKDF", "inv-php-argon2 Argon2", "inv-php-aes AES-256-GCM", "inv-php-chacha20-poly1305 XChaCha20-Poly1305", "inv-php-tls TLS 1.3"}, ""},
	{"php hmac context is not a hash", "b.php", "php", "<?php\n$ctx = hash_init('sha256', HASH_HMAC, $k);\n$e = sodium_crypto_aead_aes256gcm_encrypt($d, $a, $n, $k);\n", []string{"inv-php-hmac HMAC-SHA256", "inv-php-aes AES-256-GCM"}, ""},
	{"ruby crypto", "a.rb", "ruby", "require 'openssl'\nd = Digest::SHA256.hexdigest(s)\ne = OpenSSL::Digest.new('SHA3-256')\nm = OpenSSL::HMAC.hexdigest('SHA512', key, s)\np = OpenSSL::KDF.pbkdf2_hmac(pw, salt: salt, iterations: 600_000, length: 32, hash: 'sha256')\nh = OpenSSL::KDF.hkdf(ikm, salt: s, info: i, length: 32, hash: 'SHA256')\nx = Argon2::Password.create(pw)\nc = OpenSSL::Cipher.new('aes-256-gcm')\ny = RbNaCl::AEAD::XChaCha20Poly1305IETF.new(key)\nctx.min_version = OpenSSL::SSL::TLS1_2_VERSION\nw = Digest::MD5.hexdigest(s)\nq = OpenSSL::HMAC.digest(OpenSSL::Digest::SHA256.new, key, s)\n",
		[]string{"inv-ruby-hash SHA-256", "inv-ruby-hash SHA3-256", "inv-ruby-hmac HMAC-SHA512", "inv-ruby-pbkdf2 PBKDF2-SHA256", "inv-ruby-hkdf HKDF", "inv-ruby-argon2 Argon2", "inv-ruby-aes AES-256-GCM", "inv-ruby-chacha20-poly1305 XChaCha20-Poly1305", "inv-ruby-tls TLS 1.2", "inv-ruby-hmac HMAC-SHA256"}, ""},
	{"ruby scrypt and sha1 pbkdf2", "b.rb", "ruby", "k = OpenSSL::KDF.scrypt(pw, salt: s, N: 2**14, r: 8, p: 1, length: 32)\nold = OpenSSL::PKCS5.pbkdf2_hmac(pw, s, 1000, 20, 'sha1')\n", []string{"inv-ruby-scrypt scrypt"}, ""},
	{"swift crypto", "A.swift", "swift", "import CryptoKit\nlet d = SHA256.hash(data: data)\nlet m = HMAC<SHA384>.authenticationCode(for: data, using: key)\nlet k = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, outputByteCount: 32)\nlet s = try AES.GCM.seal(data, using: key, nonce: AES.GCM.Nonce(data: n))\nlet c = try ChaChaPoly.seal(data, using: key)\nconfig.tlsMinimumSupportedProtocolVersion = .TLSv13\nlet w = Insecure.MD5.hash(data: data)\n",
		[]string{"inv-swift-hash SHA-256", "inv-swift-hmac HMAC-SHA384", "inv-swift-hkdf HKDF", "inv-swift-aes AES-GCM", "inv-swift-chacha20-poly1305 ChaCha20-Poly1305", "inv-swift-tls TLS 1.3"}, ""},
	{"swift cryptoswift", "B.swift", "swift", "import CryptoSwift\nlet h = \"abc\".sha512()\nlet m = try HMAC(key: key, variant: .sha2(.sha256)).authenticate(bytes)\nlet p = try PKCS5.PBKDF2(password: pw, salt: salt, iterations: 600_000, keyLength: 32, variant: .sha2(.sha256)).calculate()\nlet aes = try AES(key: key, blockMode: GCM(iv: iv), padding: .noPadding)\nlet x = try AEADChaCha20Poly1305.encrypt(msg, key: key, iv: iv, authenticationHeader: hdr)\nlet q = try PKCS5.PBKDF2(password: pw, salt: salt, variant: .sha1).calculate()\n",
		[]string{"inv-swift-hash SHA-512", "inv-swift-hmac HMAC-SHA256", "inv-swift-pbkdf2 PBKDF2-SHA256", "inv-swift-aes AES-GCM", "inv-swift-chacha20-poly1305 ChaCha20-Poly1305"}, ""},
	{"erlang crypto", "a.erl", "erlang", "H = crypto:hash(sha256, D),\nS = crypto:hash(sha3_512, D),\nM = crypto:mac(hmac, sha512, K, D),\nP = crypto:pbkdf2_hmac(sha256, Pw, Salt, 600000, 32),\nC = crypto:crypto_one_time_aead(aes_256_gcm, K, IV, D, A, true),\nX = crypto:crypto_one_time_aead(chacha20_poly1305, K, IV, D, A, true),\nO = [{versions, ['tlsv1.3', 'tlsv1.2']}],\nW = crypto:hash(md5, D),\n",
		[]string{"inv-erlang-hash SHA-256", "inv-erlang-hash SHA3-512", "inv-erlang-hmac HMAC-SHA512", "inv-erlang-pbkdf2 PBKDF2-SHA256", "inv-erlang-aes AES-256-GCM", "inv-erlang-chacha20-poly1305 ChaCha20-Poly1305", "inv-erlang-tls TLS 1.3", "inv-erlang-tls TLS 1.2"}, ""},
	{"lua crypto", "a.lua", "lua", "local digest = require(\"resty.openssl.digest\")\nlocal cipher = require(\"resty.openssl.cipher\")\nlocal kdf = require(\"resty.openssl.kdf\")\nlocal sha256 = require \"resty.sha256\"\nlocal d = digest.new(\"sha384\")\nlocal hmac_sha1 = ngx.hmac_sha1\nlocal c = cipher.new(\"aes-256-gcm\")\nlocal x = cipher.new(\"chacha20-poly1305\")\nlocal k = kdf.derive({ type = \"PBKDF2\", md = \"sha256\" })\nlocal w = digest.new(\"md5\")\n",
		[]string{"inv-lua-hash SHA-256", "inv-lua-hash SHA-384", "inv-lua-hmac HMAC-SHA1", "inv-lua-aes AES-256-GCM", "inv-lua-chacha20-poly1305 ChaCha20-Poly1305", "inv-lua-pbkdf2 PBKDF2-SHA256"}, ""},
	{"lua kdf types", "b.lua", "lua", "local kdf = require(\"resty.openssl.kdf\")\nlocal a = kdf.derive({ type = \"SCRYPT\" })\nlocal b = kdf.derive({ type = \"ARGON2ID\" })\nlocal c = kdf.derive({ type = \"HKDF\" })\n",
		[]string{"inv-lua-scrypt scrypt", "inv-lua-argon2 Argon2", "inv-lua-hkdf HKDF"}, ""},
	{"elixir crypto", "a.ex", "erlang", "# :crypto.hash(:sha256, x)\nd = :crypto.hash(:sha384, x)\nopts = [versions: [:\"tlsv1.3\"]]\n",
		[]string{"inv-erlang-hash SHA-384", "inv-erlang-tls TLS 1.3"}, ""},
	{"py hashlib", "a.py", "python", "import hashlib\nd = hashlib.sha256(b).hexdigest()\ns = hashlib.sha3_256(b)\nt = {\"default\": hashlib.sha512}\nb2 = hashlib.blake2b(b)\n",
		[]string{"inv-py-hashlib SHA-256", "inv-py-hashlib SHA3-256", "inv-py-hashlib SHA-512", "inv-py-hashlib BLAKE2b"}, ""},
	{"py hash of hmac is the hmac", "a.py", "python", "import hashlib, hmac\nt = hmac.new(k, m, hashlib.sha256).digest()\nu = hmac.new(k, m, digestmod=\"sha1\")\n",
		[]string{"inv-py-hmac HMAC-SHA256", "inv-py-hmac HMAC-SHA1"}, ""},
	{"py pyca not imported", "a.py", "python", "d = hashes.Hash(hashes.SHA256())\n", nil, ""},
	{"py kdf", "a.py", "python", "import hashlib\nfrom argon2 import PasswordHasher\nk = hashlib.scrypt(pw, salt=s, n=2**14, r=8, p=1)\nph = PasswordHasher()\n", []string{"inv-py-scrypt scrypt", "inv-py-argon2 Argon2"}, ""},
	{"go x/crypto", "main.go", "go", "package main\n\nimport (\n\t\"crypto/sha256\"\n\t\"crypto/sha3\"\n\t\"crypto/sha512\"\n\t\"golang.org/x/crypto/argon2\"\n\t\"golang.org/x/crypto/chacha20poly1305\"\n\t\"golang.org/x/crypto/hkdf\"\n\t\"golang.org/x/crypto/scrypt\"\n)\n\nfunc main() {\n\tk := argon2.IDKey(pw, s, 1, 64*1024, 4, 32)\n\ta, _ := chacha20poly1305.NewX(k)\n\tr := hkdf.New(sha256.New, s, salt, info)\n\td, _ := scrypt.Key(pw, s, 32768, 8, 1, 32)\n\th := sha256.Sum224(p)\n\tx := sha3.Sum256(p)\n\ty := sha512.Sum512(p)\n}\n",
		[]string{"inv-go-argon2 Argon2", "inv-go-chacha20-poly1305 ChaCha20-Poly1305", "inv-go-hkdf HKDF", "inv-go-scrypt scrypt", "inv-go-sha224 SHA-224", "inv-go-sha3 SHA3-256", "inv-go-sha512 SHA-512"}, ""},
	{"java pbkdf2 name", "A.java", "java", "enum K { LEGACY(\"PBKDF2WithHmacSHA512\"); final String v; K(String v) { this.v = v; } }\n", []string{"inv-java-pbkdf2-name PBKDF2-SHA512"}, ""},
	{"js kdf and tls", "a.js", "javascript", "const crypto = require(\"crypto\");\nconst tls = require(\"tls\");\ncrypto.hkdfSync(\"sha256\", k, s, i, 32);\ncrypto.scryptSync(pw, s, 64);\ntls.createServer({ minVersion: \"TLSv1.3\" });\n",
		[]string{"inv-js-node-hkdf HKDF", "inv-js-node-scrypt scrypt", "inv-js-tls TLS 1.3"}, ""},
	{"cs hkdf and tls", "P.cs", "csharp", "using System.Security.Cryptography;\nusing System.Security.Authentication;\nbyte[] k = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32);\nh.SslProtocols = SslProtocols.Tls13;\n", []string{"inv-cs-hkdf HKDF", "inv-cs-tls TLS 1.3"}, ""},
	{"c hkdf", "a.c", "c", "#include <openssl/kdf.h>\nEVP_KDF *k = EVP_KDF_fetch(NULL, \"HKDF\", NULL);\n", []string{"inv-c-openssl-hkdf HKDF"}, ""},
	{"py hash in a comment", "a.py", "python", "import hashlib\n# hashlib.sha256 was replaced\n", nil, ""},
	{"py pyca", "a.py", "python", "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305\nfrom cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\nfrom cryptography.hazmat.primitives.kdf.hkdf import HKDF\nfrom cryptography.hazmat.primitives import hashes\nc = Cipher(algorithms.AES(key), modes.CBC(iv))\na = AESGCM(AESGCM.generate_key(bit_length=256))\nx = ChaCha20Poly1305(k)\nk = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=s, iterations=600_000)\nh = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b\"x\")\nd = hashes.Hash(hashes.SHA384())\n",
		[]string{"inv-py-aes AES-CBC", "inv-py-aes AES-GCM", "inv-py-chacha20-poly1305 ChaCha20-Poly1305", "inv-py-pbkdf2 PBKDF2-SHA256", "inv-py-hkdf HKDF", "inv-py-cryptography-hash SHA-384"}, ""},
	{"py tls", "a.py", "python", "import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n", []string{"inv-py-tls TLS 1.3"}, ""},
	{"java jca", "A.java", "java", "import java.security.MessageDigest;\nimport javax.crypto.*;\nimport javax.net.ssl.SSLContext;\nbyte[] d = MessageDigest.getInstance(\"SHA-256\").digest(p);\nCipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");\nMac m = Mac.getInstance(\"HmacSHA512\");\nSecretKeyFactory f = SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\");\nCipher x = Cipher.getInstance(\"ChaCha20-Poly1305\");\nSSLContext s = SSLContext.getInstance(\"TLSv1.3\");\n",
		[]string{"inv-java-digest SHA-256", "inv-java-aes AES-GCM", "inv-java-mac HMAC-SHA512", "inv-java-pbkdf2 PBKDF2-SHA256", "inv-java-chacha20 ChaCha20-Poly1305", "inv-java-tls TLS 1.3"}, ""},
	{"java names for other classes", "Config.java", "java", "public final class Config {\n    public static final String SESSION_TRANSFORM = \"AES/GCM/NoPadding\";\n    static final Map<String, String> JCA = Map.of(\"HS256\", \"HmacSHA256\");\n    String note = \"HmacSHA256 checks moved to the gateway\";\n}\n",
		[]string{"inv-java-aes-name AES-GCM", "inv-java-mac-name HMAC-SHA256"}, ""},
	{"java digest enum", "A.java", "java", "import java.security.MessageDigest;\nenum P {\n    LEGACY(\"SHA-1\"),\n    CURRENT(\"SHA-256\");\n}\n", []string{"inv-java-digest-enum SHA-256"}, ""},
	{"go stdlib", "main.go", "go", "package main\n\nimport (\n\t\"crypto/aes\"\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"crypto/sha512\"\n\t\"crypto/tls\"\n\t\"golang.org/x/crypto/pbkdf2\"\n)\n\nfunc main() {\n\ts := sha256.Sum256(p)\n\tt := sha512.New384()\n\tm := hmac.New(sha256.New, k)\n\tk := pbkdf2.Key(sha512.New, pw, salt, 100000, 32)\n\tb, _ := aes.NewCipher(k)\n\tc := &tls.Config{MinVersion: tls.VersionTLS13}\n}\n",
		[]string{"inv-go-sha256 SHA-256", "inv-go-sha384 SHA-384", "inv-go-hmac HMAC-SHA256", "inv-go-pbkdf2 PBKDF2-SHA512", "inv-go-aes AES", "inv-go-tls TLS 1.3"}, ""},
	{"go suites", "main.go", "go", "package main\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{CipherSuites: []uint16{\n\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n}}\n",
		[]string{"inv-go-tls-suites TLS cipher suites"}, ""},
	{"js node", "a.js", "javascript", "const { createHash, createHmac, createCipheriv, pbkdf2Sync } = require(\"crypto\");\nconst d = createHash(\"sha3-256\").update(p).digest(\"hex\");\nconst t = createHmac(\"sha256\", k).update(p).digest(\"hex\");\nconst c = createCipheriv(\"aes-256-gcm\", k, iv);\nconst x = createCipheriv(\"chacha20-poly1305\", k, iv, { authTagLength: 16 });\nconst k2 = pbkdf2Sync(pw, salt, 100000, 32, \"sha512\");\n",
		[]string{"inv-js-node-hash SHA3-256", "inv-js-node-hmac HMAC-SHA256", "inv-js-node-cipher AES-256-GCM", "inv-js-node-cipher ChaCha20-Poly1305", "inv-js-node-pbkdf2 PBKDF2-SHA512"}, ""},
	{"cs", "P.cs", "csharp", "using System.Security.Cryptography;\nvar h = SHA256.HashData(p);\nusing var m = new HMACSHA256(k);\nusing Aes a = Aes.Create();\nusing var g = new AesGcm(k, 16);\nvar d = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 100000, HashAlgorithmName.SHA512, 32);\nusing var x = new ChaCha20Poly1305(k);\n",
		[]string{"inv-cs-hash SHA-256", "inv-cs-hmac HMAC-SHA256", "inv-cs-aes AES", "inv-cs-aes AES-GCM", "inv-cs-pbkdf2 PBKDF2-SHA512", "inv-cs-chacha20-poly1305 ChaCha20-Poly1305"}, ""},
	{"c openssl", "a.c", "c", "#include <openssl/evp.h>\n#include <openssl/hmac.h>\nshow(EVP_sha256(), p);\nEVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, iv);\nHMAC(EVP_sha512(), k, n, d, dn, t, &tn);\nPKCS5_PBKDF2_HMAC(pw, n, s, sn, 100000, EVP_sha256(), 32, out);\nEVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, k, iv);\nSSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);\n",
		[]string{"inv-c-openssl-hash SHA-256", "inv-c-openssl-aes AES-256-GCM", "inv-c-openssl-hmac HMAC-SHA512", "inv-c-openssl-pbkdf2 PBKDF2-SHA256", "inv-c-openssl-chacha20 ChaCha20-Poly1305", "inv-c-openssl-tls TLS 1.3"}, ""},
	{"c openssl suites", "a.c", "c", "#include <openssl/ssl.h>\nSSL_CTX_set_cipher_list(ctx, \"ECDHE-RSA-AES128-GCM-SHA256\");\n", []string{"inv-c-openssl-suites TLS cipher suites"}, ""},
	{"c libsodium", "a.c", "c", "#include <sodium.h>\ncrypto_aead_xchacha20poly1305_ietf_encrypt(c, &cl, m, ml, NULL, 0, NULL, n, k);\ncrypto_aead_aes256gcm_encrypt(c, &cl, m, ml, NULL, 0, NULL, n, k);\ncrypto_generichash(h, sizeof h, m, ml, NULL, 0);\ncrypto_hash_sha256(h, m, ml);\ncrypto_auth_hmacsha256(t, m, ml, k);\ncrypto_pwhash(k, sizeof k, pw, pwl, s, ops, mem, alg);\n",
		[]string{"inv-c-sodium-aead XChaCha20-Poly1305", "inv-c-sodium-aead AES-256-GCM", "inv-c-sodium-blake2b BLAKE2b", "inv-c-sodium-hash SHA-256", "inv-c-sodium-hmac HMAC-SHA256", "inv-c-sodium-pwhash Argon2"}, ""},
	{"nginx", "nginx.conf", "conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA;\n# ssl_protocols TLSv1.3;\n", []string{"inv-conf-tls TLS 1.2", "inv-conf-tls-suites TLS cipher suites"}, ""},
	{"apache tls off", "ssl.conf", "conf", "SSLProtocol all -TLSv1.3\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n", []string{"inv-conf-tls TLS 1.2", "inv-conf-tls TLS 1.3"}, ""},
	{"sshd ciphers", "sshd_config", "conf", "Ciphers aes128-cbc,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n", []string{"inv-conf-ssh-ciphers AES-128-CBC", "inv-conf-ssh-ciphers AES-256-GCM", "inv-conf-ssh-ciphers ChaCha20-Poly1305"}, ""},
	{"ipsec", "swanctl.conf", "conf", "proposals = aes256-sha256-modp2048\nesp_proposals = chacha20poly1305-x25519\n", []string{"inv-conf-ipsec AES-256", "inv-conf-ipsec HMAC-SHA256", "inv-conf-ipsec ChaCha20-Poly1305"}, ""},
	{"spring yaml", "application.yml", "k8s", "server:\n  ssl:\n    enabled-protocols: TLSv1.1,TLSv1.2\n    ciphers:\n      - TLS_RSA_WITH_AES_128_CBC_SHA\n", []string{"inv-k8s-tls TLS 1.2", "inv-k8s-tls-suites TLS cipher suites"}, ""},
	{"tf kms", "kms.tf", "terraform", "resource \"aws_kms_key\" \"a\" {\n  enable_key_rotation = true\n}\nresource \"aws_kms_key\" \"b\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\nresource \"google_kms_crypto_key\" \"c\" {\n  version_template {\n    algorithm = \"GOOGLE_SYMMETRIC_ENCRYPTION\"\n  }\n}\n",
		[]string{"inv-tf-aws-kms-symmetric AES-256-GCM", "inv-tf-gcp-kms-symmetric AES-256-GCM"}, ""},
}

func TestInventoryRuleCases(t *testing.T) {
	set := inventorySet(t)
	for _, c := range inventoryCases {
		var got []string
		for _, f := range ScanFile(c.file, c.lang, []byte(c.src), set.ForLanguage(c.lang)) {
			got = append(got, f.RuleID+" "+f.Algorithm)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s:\n got  %v\n want %v", c.name, got, c.want)
		}
	}
}

func TestEveryInventoryRuleHasACase(t *testing.T) {
	hit := map[string]bool{}
	for _, c := range inventoryCases {
		for _, w := range c.want {
			id, _, _ := strings.Cut(w, " ")
			hit[id] = true
		}
	}
	for _, r := range inventorySet(t).All() {
		if !hit[r.ID] {
			t.Errorf("inventory rule %s has no case", r.ID)
		}
	}
}

// the inventory never changes the findings: the corpus scans the same with it
func TestInventoryLeavesFindings(t *testing.T) {
	set := builtinSet(t)
	plain, files, err := Scan(corpus, set, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var listed []model.Finding
	with, files2, err := Scan(corpus, set, Options{Inventory: inventorySet(t), OnInventory: func(fs []model.Finding) { listed = append(listed, fs...) }})
	if err != nil {
		t.Fatal(err)
	}
	if files != files2 || len(plain) != len(with) {
		t.Fatalf("files %d/%d, findings %d/%d", files, files2, len(plain), len(with))
	}
	for i := range plain {
		if key(plain[i]) != key(with[i]) || plain[i].Algorithm != with[i].Algorithm {
			t.Errorf("finding %d: %s / %s", i, key(plain[i]), key(with[i]))
		}
	}
	if len(listed) == 0 {
		t.Error("nothing listed in the corpus")
	}
	for _, f := range listed {
		if !strings.HasPrefix(f.RuleID, "inv-") {
			t.Errorf("%s listed by %s", f.Location, f.RuleID)
		}
	}
}

func TestInventoryNames(t *testing.T) {
	cases := []struct{ group, text, want string }{
		{"AES", "EVP_aes_128_ecb()", "AES-128-ECB"},
		{"AES", "Cipher.getInstance(\"AES/CBC/PKCS5Padding\")", "AES-CBC"},
		{"AES", "aes.NewCipher(key)", "AES"},
		{"AES", "c = Cipher(algorithms.AES(k), modes.CTR(n))", "AES-CTR"},
		{"AES", "AESEngine engine = new AESEngine()", "AES"},
		{"SHA-2/SHA-3", "EVP_sha512_256()", "SHA-512/256"},
		{"SHA-2/SHA-3", "no hash here", ""},
		{"SHA-2", "HMACSHA256", ""},
		{"HMAC", "hmac.New(newHash, k)", "HMAC"},
		{"HMAC", "Mac.getInstance(\"HmacSHA3-256\")", "HMAC-SHA3-256"},
		{"AES/ChaCha20-Poly1305/HMAC", "esp = aes128gcm16-x25519", "AES-128-GCM"},
		{"TLS", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;", "TLS 1.2,TLS 1.3"},
		{"TLS", "SslProtocols.Tls12 | SslProtocols.Tls13", "TLS 1.2,TLS 1.3"},
		{"TLS", "TLS1_1_VERSION", ""},
		{"ChaCha20-Poly1305", "KeyGenerator.getInstance(\"ChaCha20\")", "ChaCha20"},
		{"TLS cipher suites", "anything", "TLS cipher suites"},
	}
	for _, c := range cases {
		if got := strings.Join(inventoryNames(c.group, c.text), ","); got != c.want {
			t.Errorf("%s in %q: %q, want %q", c.group, c.text, got, c.want)
		}
	}
}
