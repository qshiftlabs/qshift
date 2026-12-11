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
	{"dart crypto", "a.dart", "dart", "import 'package:crypto/crypto.dart';\nimport 'package:cryptography/cryptography.dart';\nfinal h = sha256.convert(d);\nfinal m = Hmac(sha512, key);\nfinal p = Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 600000, bits: 256);\nfinal a = AesGcm.with256bits();\nfinal c = Chacha20.poly1305Aead();\nfinal w = md5.convert(d);\n",
		[]string{"inv-dart-hash SHA-256", "inv-dart-hmac HMAC-SHA512", "inv-dart-hmac HMAC-SHA256", "inv-dart-pbkdf2 PBKDF2-SHA256", "inv-dart-aes AES-256-GCM", "inv-dart-chacha20-poly1305 ChaCha20-Poly1305"}, ""},
	{"erlang crypto", "a.erl", "erlang", "H = crypto:hash(sha256, D),\nS = crypto:hash(sha3_512, D),\nM = crypto:mac(hmac, sha512, K, D),\nP = crypto:pbkdf2_hmac(sha256, Pw, Salt, 600000, 32),\nC = crypto:crypto_one_time_aead(aes_256_gcm, K, IV, D, A, true),\nX = crypto:crypto_one_time_aead(chacha20_poly1305, K, IV, D, A, true),\nO = [{versions, ['tlsv1.3', 'tlsv1.2']}],\nW = crypto:hash(md5, D),\n",
		[]string{"inv-erlang-hash SHA-256", "inv-erlang-hash SHA3-512", "inv-erlang-hmac HMAC-SHA512", "inv-erlang-pbkdf2 PBKDF2-SHA256", "inv-erlang-aes AES-256-GCM", "inv-erlang-chacha20-poly1305 ChaCha20-Poly1305", "inv-erlang-tls TLS 1.3", "inv-erlang-tls TLS 1.2"}, ""},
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
