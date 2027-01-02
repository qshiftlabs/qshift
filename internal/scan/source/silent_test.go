package source

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// each of these once made the scanner say nothing about a use that is there
func TestNothingHidesAFinding(t *testing.T) {
	set := builtinSet(t)
	for _, c := range []struct {
		name, file, rule string
		want             []int
		body             string
	}{
		//a plan in a comment is no setting
		{"comment in list", "a.go", "go-tls-curves-no-pq", []int{4}, "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\t// tls.X25519MLKEM768, breaks old proxies\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}"},
		{"comment behind list", "a.go", "go-tls-curves-no-pq", []int{3}, "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}} // TODO: add X25519MLKEM768"},
		{"real group stays fine", "a.go", "go-tls-curves-no-pq", nil, "package a\nimport \"crypto/tls\"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}} // both"},
		{"nginx comment", "nginx.conf", "conf-groups-no-pq", []int{1}, "ssl_ecdh_curve X25519:prime256v1; # TODO X25519MLKEM768 after OpenSSL 3.5\n"},
		//the same name in two functions
		{"java twice", "A.java", "java-weak-cipher", []int{5, 9}, "import javax.crypto.Cipher;\nclass A {\n byte[] enc(byte[] d) {\n  String algorithm = \"DES\";\n  Cipher c = Cipher.getInstance(algorithm);\n }\n byte[] dec(byte[] d) {\n  String algorithm = \"DES\";\n  Cipher c = Cipher.getInstance(algorithm);\n }\n}"},
		{"python, two values", "a.py", "py-hashlib-md5", []int{4}, "import hashlib\ndef a(x):\n    alg = \"md5\"\n    return hashlib.new(alg, x)\ndef b(x):\n    alg = \"sha256\"\n    return hashlib.new(alg, x)\n"},
		{"python, both branches", "a.py", "py-hashlib-md5", []int{7}, "import hashlib\ndef a(x, old):\n    if old:\n        alg = \"md5\"\n    else:\n        alg = \"sha256\"\n    return hashlib.new(alg, x)\n"},
		{"js, three functions", "a.js", "js-node-weak-hash", []int{4, 8}, "const crypto = require('crypto');\nfunction a(x) {\n  const alg = 'md5';\n  return crypto.createHash(alg).update(x);\n}\nfunction b(x) {\n  const alg = 'sha1';\n  return crypto.createHash(alg).update(x);\n}\nfunction c(x) {\n  const alg = 'sha256';\n  return crypto.createHash(alg).update(x);\n}\n"},
		//names with an object or class before them
		{"self", "a.py", "py-hashlib-md5", []int{5}, "import hashlib\nclass A:\n    ALG = \"md5\"\n    def f(self, x):\n        return hashlib.new(self.ALG, x)\n"},
		{"class name", "A.java", "java-weak-cipher", []int{4}, "import javax.crypto.Cipher;\nclass A {\n static final String ALGO = \"DES\";\n void f() { Cipher c = Cipher.getInstance(A.ALGO); }\n}"},
		{"this", "A.java", "java-weak-cipher", []int{4}, "import javax.crypto.Cipher;\nclass A {\n private final String algo = \"DES\";\n void f() { Cipher c = Cipher.getInstance(this.algo); }\n}"},
		//one argument per line
		{"python def", "a.py", "py-hashlib-md5", []int{6}, "import hashlib\ndef f(\n    data,\n    alg=\"md5\",\n):\n    return hashlib.new(alg, data)\n"},
		{"ts function", "a.ts", "js-node-weak-hash", []int{6}, "import crypto from 'crypto';\nexport function f(\n  data: string,\n  alg = 'md5',\n): string {\n  return crypto.createHash(alg).update(data).digest('hex');\n}\n"},
		{"call over lines", "a.py", "py-hashlib-md5", []int{4}, "import hashlib\ndef f(data, alg):\n    return hashlib.new(alg, data)\nx = f(\n    data,\n    \"md5\",\n)\n"},
		//a chain with the dot on the next line
		{"java chain", "A.java", "java-weak-hash", []int{3}, "import java.security.MessageDigest;\nclass A { void f() {\n byte[] b = MessageDigest\n   .getInstance(\"MD5\")\n   .digest(x);\n}}"},
		{"c# chain", "a.cs", "cs-weak-hash", []int{2}, "using System.Security.Cryptography;\nvar h = MD5\n  .Create();\n"},
		//words on the right side of the assignment
		{"length on the right", "a.py", "py-insecure-random-secret", []int{3}, "import random\nimport string\ntoken = \"\".join(random.choice(string.ascii_letters) for _ in range(token_length))\n"},
		{"length on the left", "a.py", "py-insecure-random-secret", nil, "import random\ntoken_length = random.randint(10, 20)\n"},
		{"secure in the name", "A.java", "java-insecure-random-secret", []int{1}, "String secureToken = String.valueOf(new Random().nextInt(999999));\n"},
		{"seeded by SecureRandom", "A.java", "java-insecure-random-secret", nil, "String token = String.valueOf(new Random(new SecureRandom().nextLong()).nextInt(999999));\n"},
		{"import list", "a.py", "py-insecure-random-secret", []int{2}, "import string, random\ntoken = \"\".join(random.choice(string.ascii_letters) for _ in range(32))\n"},
		//several commands on a line
		{"echo behind", "Dockerfile", "shell-keytool-classic", []int{2}, "FROM x\nRUN keytool -genkeypair -keyalg RSA -keysize 2048 -alias a \\\n  && echo \"done\"\n"},
		{"echo || ", "a.sh", "shell-keytool-classic", []int{1}, "keytool -genkeypair -keyalg RSA -alias a || echo \"keytool failed\"\n"},
		{"description", "a.sh", "shell-aws-kms-rsa", []int{1}, "aws kms create-key --key-spec RSA_2048 --description=\"signing\"\n"},
		{"only printed", "a.sh", "shell-keytool-classic", nil, "echo \"run keytool -genkeypair -keyalg RSA; then go on\"\n"},
		{"comment in a Dockerfile command", "Dockerfile", "shell-openssl-rsa", []int{2}, "FROM x\nRUN openssl req -x509 \\\n  # make key\n  -newkey rsa:2048 -out c\n"},
		//text blocks
		{"heredoc", "a.php", "php-weak-hash", []int{7}, "<?php\n$robots = <<<EOT\nUser-agent: *\nDisallow: /wp-admin/*\nEOT;\n\n$h = md5($data);\n\n/** docs */\nfunction z() {}\n"},
		{"jsx text", "a.jsx", "js-node-weak-hash", []int{3}, "const crypto = require('crypto');\nconst a = <p>Put files in src/*</p>;\ncrypto.createHash('md5').update(x);\n/* end */\n"},
		{"c# verbatim", "a.cs", "cs-weak-hash", []int{4}, "using System.Security.Cryptography;\nvar s = @\"a\n b /* c\";\nvar h = MD5.Create();\n/* end */\n"},
		{"php attribute", "a.php", "php-weak-hash", []int{2}, "<?php\n#[Pure] function h($data) { return md5($data); }\n"},
		//other things in the same file
		{"java encryptors", "A.java", "java-jasypt-default-des", []int{3}, "import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;\nclass A { void f() {\n  StandardPBEStringEncryptor a = new StandardPBEStringEncryptor();\n  StandardPBEStringEncryptor b = new StandardPBEStringEncryptor();\n  b.setAlgorithm(\"PBEWITHHMACSHA512ANDAES_256\");\n}}"},
		{"other document", "a.yaml", "k8s-proxy-groups-no-pq", []int{6}, "apiVersion: v1\nkind: CustomResourceDefinition\n---\ntls:\n  options:\n    curvePreferences:\n      - CurveP256\n"},
		{"two keys on a line", "a.json", "json-azure-key-rsa", []int{1}, "[{\"kty\": \"RSA\", \"n\": \"a\", \"e\": \"AQAB\"}, {\"kty\": \"RSA\", \"key_size\": 2048, \"attributes\": {}}]"},
		{"wireguard name", "wg0.conf", "conf-wireguard-no-psk", []int{4}, "[Interface]\nPrivateKey = x\n\n[Peer] # Alice\nPublicKey = a\nAllowedIPs = 10.0.0.2/32\n\n[Peer]\nPublicKey = b\nPresharedKey = c\nAllowedIPs = 10.0.0.3/32\n"},
		{"nginx over lines", "nginx.conf", "conf-tls-old", []int{1}, "ssl_protocols\n  TLSv1\n  TLSv1.2;\n"},
		{"apache over lines", "httpd.conf", "conf-tls-old", []int{1}, "SSLProtocol \\\n  +TLSv1 +TLSv1.2\n"},
		//marks of a comment inside something else
		{"lua inline", "a.lua", "lua-weak-hash", []int{1}, "local a = f(x --[[ salt ]], ngx.md5(y))\n"},
		{"lua long string", "a.lua", "lua-weak-hash", []int{1}, "local s = [[ a -- b ]] .. ngx.md5(x)\n"},
		{"php in html", "a.php", "php-weak-hash", []int{1}, "<td>Item #<?php echo md5($x) ?></td>\n"},
		{"php after a comment", "a.php", "php-weak-hash", []int{1}, "<?php // cache key ?><b><?= md5($x) ?></b>\n"},
		{"shell parameter", "entry.sh", "shell-openssl-rsa", []int{1}, "desc=${line%% #*} ; openssl genrsa -out k 2048\n"},
		{"shell escaped blank", "Dockerfile", "shell-openssl-rsa", []int{2}, "FROM x\nRUN sed -e s/\\ #.*// f && openssl genrsa -out k 2048\n"},
		{"nested template", "a.js", "js-node-weak-hash", []int{2}, "const crypto = require('crypto');\nconst k = `${tls ? `//${host}` : ''}/x?h=${crypto.createHash('md5').update(x).digest('hex')}`;\n"},
		{"ruby regex", "a.rb", "ruby-weak-hash", []int{2}, "require 'digest'\nd = y.gsub(/ #/, '') + Digest::MD5.hexdigest(y)\n"},
		{"python long string", "a.py", "py-hashlib-md5", []int{3}, "import hashlib\nx = \"\"\"a\n color # blue\"\"\" + hashlib.md5(y).hexdigest()\n"},
		{"c++ raw string", "a.cpp", "c-openssl-weak-hash", []int{2}, "#include <openssl/md5.h>\nauto u = R\"(a \" // b)\"; void f() { MD5_Init(&c); }\n"},
		//and comments that are comments
		{"stray backtick", "a.jsx", "js-node-weak-hash", nil, "const crypto = require('crypto');\nconst b = <p>Press the ` key</p>;\n// old: crypto.createHash('md5')\n"},
		{"word in a comment", "a.h", "c-mbedtls-rsa", nil, "#include \"mbedtls/rsa.h\"\nmbedtls_pk_sigalg_t sig_pk;  /**< algorithm, e.g. MBEDTLS_PK_RSA */\n"},
		{"rust, other curve", "a.rs", "rust-secp256k1", nil, "use secp256k1::Secp256k1;\nfn f() { let k = p384::SecretKey::from_slice(&b); }\n"},
		{"rust, its own rule", "a.rs", "rust-ecc", []int{2}, "use secp256k1::Secp256k1;\nfn f() { let k = p384::SecretKey::from_slice(&b); }\n"},
		{"routeros script", "a.rsc", "conf-mikrotik-cert-classic", []int{4}, "/system script\nadd name=x source=\":do {/certificate \\r\\\n    \\n  add name=ca \\\n    \\n  key-size=4096 trusted=yes\"\n"},
		{"cisco classic extra exchange", "asa.conf", "conf-cisco-ike-no-pq", []int{3}, "crypto ikev2 policy 10\n encryption aes-256\n group 21\n additional-key-exchange 1\n  key-exchange-method 19\n"},
		//values that belong to something else
		{"other class", "A.java", "java-weak-hash", nil, "import java.security.MessageDigest;\nclass A {\n static final String ALGO = \"MD5\";\n void f() { MessageDigest d = MessageDigest.getInstance(Strong.ALGO); }\n}"},
		{"this of another class", "a.js", "js-node-weak-hash", nil, "const crypto = require('crypto');\nfunction a() {\n  const alg = 'md5';\n  return alg;\n}\nclass B {\n  f(x) {\n    return crypto.createHash(this.alg).update(x);\n  }\n}\n"},
		{"set again", "a.py", "py-hashlib-md5", []int{4}, "import hashlib\ndef f(x):\n    alg = \"md5\"\n    a = hashlib.new(alg, x)\n    alg = \"sha256\"\n    b = hashlib.new(alg, x)\n    return a, b\n"},
		{"switch", "a.js", "js-node-weak-hash", []int{11}, "const crypto = require('crypto');\nfunction a(x, old) {\n  let alg;\n  switch (old) {\n    case 1:\n      alg = 'md5';\n      break;\n    default:\n      alg = 'sha256';\n  }\n  return crypto.createHash(alg).update(x);\n}\n"},
		{"brace in a key id", "a.json", "json-azure-key-rsa", nil, "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"a}b\",\"n\":\"x\",\"e\":\"AQAB\",\"key_ops\":[\"verify\"]},{\"kty\":\"RSA\",\"n\"  :\"x\",\"key_ops\":[\"verify\"]}]}"},
		{"jasypt helper", "A.java", "java-jasypt-default-des", nil, "import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;\nclass A { void f() {\n  StandardPBEStringEncryptor a = new StandardPBEStringEncryptor();\n  setup(a);\n}\nvoid setup(StandardPBEStringEncryptor e) { e.setAlgorithm(\"PBEWITHHMACSHA512ANDAES_256\"); }}"},
		{"wireguard lower case", "wg0.conf", "conf-wireguard-no-psk", nil, "[interface]\nprivatekey = x\n[peer]\npublickey = b\npresharedkey = c\nAllowedIPs = 10.0.0.3/32\n"},
		{"junos note in quotes", "j.conf", "conf-junos-ike-no-pq", nil, "set security ike proposal P1 dh-group group20\nset security ike gateway G1 description \"path /* old\"\nset security ike policy POL1 proposals P1\nset security ike gateway G1 ike-policy POL1\nset security ike gateway G1 ppk-profile PP\n"},
		{"panorama stack", "p.conf", "conf-panos-ike-no-pq", nil, "set template T1 config network ike crypto-profiles ike-crypto-profiles P dh-group group20\nset template-stack S1 config network ike gateway G protocol ikev2 ike-crypto-profile P\nset template-stack S1 config network ike gateway G protocol ikev2 pq-ppk enabled yes\nset template-stack S1 config network ike gateway G protocol version ikev2\n"},
		//comments and the steps around the search
		{"note behind a call", "A.java", "java-weak-hash", []int{3}, "import java.security.MessageDigest;\nclass A { byte[] b(byte[] x) {\n  MessageDigest d = MessageDigest.getInstance( // the old one\n    \"MD5\"); } }\n"},
		{"note behind a definition", "a.c", "c-openssl-weak-hash", []int{3}, "#include <openssl/evp.h>\n#define ALG EVP_md5 /* old */\nvoid f() { EVP_DigestInit_ex(c, ALG(), NULL); }\n"},
		{"helper only in a comment", "a.py", "py-hashlib-md5", nil, "import hashlib\ndef h(alg, x):\n    return hashlib.new(alg, x)\ny = 1 # h(\"md5\", x)\n"},
		{"word behind #", "a.py", "py-hashlib-md5", nil, "import hashlib\nx = 1 # was hashlib.md5(x)\n"},
		{"brace in a comment", "a.js", "js-node-weak-hash", []int{5}, "const crypto = require('crypto');\nfunction h(x, alg = 'md5') {\n  // }\n  let y = x; // }\n  return crypto.createHash(alg).update(y);\n}\n"},
		{"column 0 comment in a body", "a.py", "py-hashlib-md5", []int{4}, "import hashlib\ndef h(x, alg=\"md5\"):\n# note\n    return hashlib.new(alg, x)\n"},
		{"constant in a call over lines", "a.py", "py-hashlib-md5", []int{5}, "import hashlib\nALG = \"md5\"\ndef h(alg, x):\n    return hashlib.new(alg, x)\ny = h(\n    ALG,\n    x,\n)\n"},
		{"else of the outer if", "a.py", "py-hashlib-md5", []int{8}, "import hashlib\ndef f(x, a, b):\n    if a:\n        if b:\n            alg = \"md5\"\n    else:\n        alg = \"sha256\"\n    return hashlib.new(alg, x)\n"},
		{"jasypt in properties", "A.java", "java-jasypt-default-des", []int{3}, "import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;\nclass A { void f() {\n  StandardPBEStringEncryptor a = new StandardPBEStringEncryptor();\n  Properties p = new EncryptableProperties(a);\n  b.setAlgorithm(\"PBEWITHHMACSHA512ANDAES_256\");\n}}"},
		{"stack without the template", "p.conf", "conf-panos-ike-no-pq", []int{2}, "set template T1 config network ike crypto-profiles ike-crypto-profiles P dh-group group20\nset template T2 config network ike crypto-profiles ike-crypto-profiles P dh-group group20\nset template-stack S1 templates [ T1 ]\nset template-stack S1 config network ike gateway G protocol ikev2 ike-crypto-profile P\nset template-stack S1 config network ike gateway G protocol ikev2 pq-ppk enabled yes\nset template-stack S1 config network ike gateway G protocol version ikev2\n"},
		{"common property name", "a.ts", "js-webcrypto-classic", nil, "const a = {\n  name: \"ECDSA\",\n};\nconst b = {\n  name: \"ECDSA\",\n};\nconst c = { name: shape.signingAlgorithm.name, hash } as Algorithm;\n"},
		//text over several lines with a comment mark in it
		{"rust raw", "a.rs", "rust-rsa", []int{4}, "use rsa::RsaPrivateKey;\nconst S: &str = r#\"a \"x\"\n b /* c\"#;\nfn f() { RsaPrivateKey::new(&mut r, 2048); }\n/* end */\n"},
		{"rust string", "a.rs", "rust-rsa", []int{4}, "use rsa::RsaPrivateKey;\nconst S: &'static str = \"a \\\" x\n b /* c\";\nfn f() { RsaPrivateKey::new(&mut r, 2048); }\n/* end */\n"},
		{"c++ raw", "a.cpp", "c-openssl-weak-hash", []int{4}, "#include <openssl/md5.h>\nauto s = R\"sql(a \"\n /* b )sql\";\nvoid f() { MD5_Init(&c); }\n/* end */\n"},
		{"php string", "a.php", "php-weak-hash", []int{4}, "<?php\n$q = 'SELECT a\n /* b';\n$h = md5($x);\n/* end */\n"},
		{"dart string", "a.dart", "dart-weak-hash", []int{4}, "import 'package:crypto/crypto.dart';\nvar s = '''a\n /* b''';\nvar h = md5.convert(x);\n/* end */\n"},
		{"php apostrophe in html", "a.php", "php-weak-hash", []int{4}, "<p>don't</p>\n<?php\n/* md5($x) */\n$h = md5($x);\n/* it's md5($x) */\n"},
		//nested comments
		{"kotlin nested", "a.kt", "java-weak-hash", nil, "import java.security.MessageDigest\n/* a /* b */ MessageDigest.getInstance(\"MD5\") */\n"},
		{"kotlin after nested", "a.kt", "java-weak-hash", []int{5}, "import java.security.MessageDigest\n/* a\n /* b */\n MessageDigest.getInstance(\"MD5\") */\nval m = MessageDigest.getInstance(\"MD5\")\n"},
		{"rust, count that does not close", "a.rs", "rust-rsa", []int{3}, "use rsa::RsaPrivateKey;\n/* a /* b */\nfn f() { RsaPrivateKey::new(&mut r, 2048); }\n"},
		//files that were not read
		{"windows batch", "a.bat", "shell-openssl-rsa", []int{3}, "@echo off\nREM openssl genrsa -out old 1024\nopenssl genrsa ^\n  -out k 2048\n"},
		{"jenkinsfile", "Jenkinsfile", "shell-openssl-rsa", []int{4, 7}, "pipeline {\n // openssl genrsa 1024\n steps {\n  sh 'openssl genrsa -out k 2048'\n  sh '''\n   ls /*\n   openssl genrsa -out k 4096\n  '''\n }\n}\n/* end */\n"},
		{"jenkins label", "Jenkinsfile", "shell-keytool-classic", []int{1}, "sh label: 'make key', script: 'keytool -genkeypair -keyalg RSA -alias a'\n"},
		{"batch &", "a.cmd", "shell-keytool-classic", []int{1}, "keytool -genkeypair -keyalg RSA -alias a & echo \"done\"\n"},
		{"batch comments", "a.bat", "shell-openssl-rsa", nil, "REM\topenssl genrsa 2048\n@ rem openssl genrsa 2048\n:: openssl genrsa 2048\n"},
		{"redirect is no separator", "a.sh", "shell-openssl-rsa", []int{1}, "openssl genrsa -out k 2048 > l 2>&1\n"},
		{"c# verbatim with a quote", "a.cs", "cs-weak-hash", []int{4}, "using System.Security.Cryptography;\nvar s = @\"\"\"a\"\" b\n /* c\";\nvar h = MD5.Create();\n/* end */\n"},
		//one argument per line
		{"c arguments", "a.c", "c-openssl-groups-no-pq", []int{3}, "#include <openssl/ssl.h>\nvoid f() {\n  SSL_CTX_set1_groups_list(\n    ctx,\n    \"P-256:X25519\"\n  );\n}\n"},
		{"c arguments, good group", "a.c", "c-openssl-groups-no-pq", nil, "#include <openssl/ssl.h>\nvoid f() {\n  SSL_CTX_set1_groups_list(\n    ctx,\n    \"X25519MLKEM768:P-256\"\n  );\n}\n"},
		{"php arguments", "a.php", "php-openssl-weak-cipher", []int{2}, "<?php\n$c = openssl_encrypt(\n  $data,\n  'des-ede3-cbc',\n  $key\n);\n"},
		{"next line matches too", "a.py", "py-stark-ecdsa", []int{3, 7}, "from starkware.crypto.signature.signature import sign, verify\ndef f(msg_hash, priv_key):\n    r, s = sign(\n        msg_hash,\n        priv_key\n    )\n    return verify(msg_hash, r, s, k)\n"},
		{"password below", "a.php", "php-weak-hash", nil, "<?php\n$pw = md5(\n  $password\n);\n"},
		{"callback is no argument list", "a.js", "js-node-weak-hash", []int{4}, "const crypto = require('crypto');\napp.get(\n  '/x', (q, r) => {\n  r.send(crypto.createHash('md5').update(q).digest());\n});\n"},
		{"nginx on one line", "nginx.conf", "conf-tls-old", []int{1}, "http { server { listen 443 ssl; ssl_protocols SSLv3 TLSv1; } }\n"},
		{"second nginx setting on a line", "nginx.conf", "conf-groups-no-pq", []int{1}, "ssl_session_timeout 5m; ssl_ecdh_curve X25519;\n"},
		{"ini comment behind a value", "app.ini", "conf-properties-weak-hash", nil, "a = 1 ; hash = MD5\n"},
		{"another call is not for security", "a.py", "py-hashlib-md5", []int{2}, "import hashlib\nx = f(hashlib.md5(a), hashlib.sha1(b, usedforsecurity=False))\n"},
		{"hmac in the next argument", "a.py", "py-hashlib-md5", []int{2}, "import hashlib, hmac\nx = f(hashlib.md5(a),\n  hmac.new(k, m, hashlib.md5))\n"},
		{"an empty option below", "a.js", "js-node-groups-no-pq", []int{2}, "const https = require('https');\nhttps.createServer({ ecdhCurve: 'P-256',\n  passphrase: '' });\n"},
		{"time stamp setting", "openssl.cnf", "conf-properties-weak-hash", nil, "ess_cert_id_alg = sha1\n"},
		//rules are picked on joined text too
		{"only chained", "A.java", "java-keypair-classic", []int{2}, "import java.security.KeyPairGenerator;\nclass A { KeyPairGenerator g = KeyPairGenerator\n  .getInstance(\"RSA\"); }\n"},
	} {
		lang := LanguageOf(c.file)
		if lang == "" {
			lang = maybeByContent(c.file)
		}
		if set.Get(c.rule) == nil {
			t.Errorf("%s: no rule %s", c.name, c.rule)
			continue
		}
		var got []int
		var all []string
		for _, f := range ScanFile(c.file, lang, []byte(c.body), set.ForLanguage(lang)) {
			all = append(all, f.RuleID)
			if f.RuleID == c.rule && !slices.Contains(got, f.Location.Line) {
				got = append(got, f.Location.Line)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %s on lines %v, want %v (all: %s)", c.name, c.rule, got, c.want, strings.Join(all, " "))
		}
	}
}

// snippets show the line as it is in the file, with its comment
func TestSnippetKeepsComment(t *testing.T) {
	fs := ScanFile("a.js", "javascript", []byte("const crypto = require('crypto');\ncrypto.createHash('md5'); // old /* x */\n"), builtinSet(t).ForLanguage("javascript"))
	if len(fs) != 1 || fs[0].Snippet != "crypto.createHash('md5'); // old /* x */" {
		t.Errorf("got %+v", fs)
	}
}

func TestConfigMap(t *testing.T) {
	body := "apiVersion: v1\nkind: ConfigMap\ndata:\n  nginx.conf: |\n    server {\n      ssl_protocols TLSv1 TLSv1.2;\n    }\n  note: |\n    ssl_protocols TLSv1;\n"
	fs := scanConfigMap("cm.yaml", []byte(body), builtinSet(t).ForLanguage(ConfLanguage))
	if len(fs) != 1 || fs[0].Location.Line != 6 || fs[0].Location.Path != "cm.yaml" {
		t.Errorf("got %+v", fs)
	}
}

func TestSuppressChain(t *testing.T) {
	body := "import java.security.MessageDigest;\nclass A { byte[] b = MessageDigest\n  .getInstance(\"MD5\") //qshift:ignore java-weak-hash only an id\n  .digest(x); }\n"
	fs := ScanFile("A.java", "java", []byte(body), builtinSet(t).ForLanguage("java"))
	if len(fs) != 1 || !fs[0].Suppressed {
		t.Errorf("got %+v", fs)
	}
}

// files that repeat one thing many times stay fast
func TestManyRepeats(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	set := builtinSet(t)
	for _, c := range []struct{ file, head, unit, sep string }{
		{"a.js", "const crypto = require('crypto');\n", "a = \"md5\"\ncrypto.createHash(a);", "\n"},
		{"b.js", "const crypto = require('crypto');\n", "{[/ ", ""},
		{"c.js", "const crypto = require('crypto');\n", "x=1 /* ", ""},
		{"d.js", "const crypto = require('crypto');\n", "'\\", ""},
		{"a.yaml", "a: 1\n---\n", "- keySpec: RSA_2048", "\n"},
		{"A.java", "import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;\n", "a%d = new StandardPBEStringEncryptor();", "\n"},
		{"a.json", "[", "{\"kty\":\"RSA\",\"n\":\"a\"}", ","},
		{"a.py", "import hashlib\n", "f(", "\n"},
	} {
		var b strings.Builder
		b.WriteString(c.head)
		for i := 0; b.Len() < 200_000; i++ {
			if strings.Contains(c.unit, "%d") {
				fmt.Fprintf(&b, c.unit, i)
			} else {
				b.WriteString(c.unit)
			}
			b.WriteString(c.sep)
		}
		lang := LanguageOf(c.file)
		if lang == "" {
			lang = maybeByContent(c.file)
		}
		start := time.Now()
		ScanFile(c.file, lang, []byte(b.String()), set.ForLanguage(lang))
		if d := time.Since(start); d > 4*time.Second {
			t.Errorf("%s %q: %s for 200 kB", c.file, c.unit, d)
		} else {
			t.Logf("%s %q: %s", c.file, c.unit, d.Round(time.Millisecond))
		}
	}
}

// a word or number in a comment changes neither level nor key size
func TestCommentDoesNotChangeAFinding(t *testing.T) {
	set := builtinSet(t)
	fs := ScanFile("A.java", "java", []byte("import java.security.MessageDigest;\nclass A { Object d = MessageDigest.getInstance(\"MD5\"); // fingerprint of the \"file\"\n}\n"), set.ForLanguage("java"))
	if len(fs) != 1 || fs[0].Level != "high" {
		t.Errorf("got %+v", fs)
	}
	fs = ScanFile("B.java", "java", []byte("import java.security.KeyPairGenerator;\nclass B { void f() {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n  // g.initialize(1024);\n  g.initialize(4096);\n}}\n"), set.ForLanguage("java"))
	if len(fs) != 1 || fs[0].KeySize != 4096 {
		t.Errorf("got %+v", fs)
	}
}

func TestPrefixOfThisFile(t *testing.T) {
	body := "#include <openssl/evp.h>\nnamespace Config {\nconst char *kAlg = \"md5\";\n}\nvoid f() { EVP_get_digestbyname(Config::kAlg); }\n"
	out, _, _ := withConstants("c", SplitLines([]byte(body)), make([]bool, 6))
	if len(out) < 5 || !strings.Contains(out[4], `("md5")`) {
		t.Errorf("got %q", out)
	}
}

// the size is looked for behind a call that takes several lines
func TestKeySizeBelowArguments(t *testing.T) {
	body := "import java.security.AlgorithmParameterGenerator;\nclass A { void f() {\n  var g = AlgorithmParameterGenerator.getInstance(\n    \"DH\"\n  );\n  g.init(\n    1024\n  );\n}}\n"
	fs := ScanFile("A.java", "java", []byte(body), builtinSet(t).ForLanguage("java"))
	if len(fs) != 1 || fs[0].KeySize != 1024 {
		t.Errorf("got %+v", fs)
	}
}

// sizes of several branches: weak only when all are
func TestKeySizeOfBranches(t *testing.T) {
	set := builtinSet(t)
	for _, c := range []struct {
		a, b  string
		level model.Level
	}{{"3072", "1024", "critical"}, {"512", "1024", "high"}} {
		body := "package a\nimport \"crypto/rsa\"\nfunc f(alg string, bits int) {\n\tswitch alg {\n\tcase \"a\":\n\t\tbits = " + c.a + "\n\tcase \"b\":\n\t\tbits = " + c.b + "\n\t}\n\trsa.GenerateKey(rand.Reader, bits)\n}\n"
		fs := ScanFile("a.go", "go", []byte(body), set.ForLanguage("go"))
		if len(fs) != 1 || fs[0].Level != c.level {
			t.Errorf("%s/%s: got %+v", c.a, c.b, fs)
		}
	}
}

// usedforsecurity=False counts for its own call only
func TestTwoHashCallsOnALine(t *testing.T) {
	set := builtinSet(t)
	for line, want := range map[string]model.Level{
		"x = (hashlib.md5(a, usedforsecurity=False), hashlib.md5(b))":                        "high",
		"x = (hashlib.md5(a), hashlib.md5(b, usedforsecurity=False))":                        "high",
		"x = (hashlib.md5(a, usedforsecurity=False), hashlib.md5(b, usedforsecurity=False))": "info",
		"x = hashlib.md5(f(a), usedforsecurity=False).hexdigest()":                           "info",
		"x = hashlib.md5(\n    a,\n    usedforsecurity=False,\n)":                            "info",
		"x = getattr(hashlib, \"md5\")(a, usedforsecurity=False)":                            "info",
	} {
		fs := ScanFile("a.py", "python", []byte("import hashlib\n"+line+"\n"), set.ForLanguage("python"))
		if len(fs) != 1 || fs[0].Level != want {
			t.Errorf("%s: got %+v, want %s", line, fs, want)
		}
	}
}

// a certificate in a template too big for the key scan is still found
func TestCertificateInBigTemplate(t *testing.T) {
	cert, err := os.ReadFile(filepath.Join("..", "keyfiles", "testdata", "unread", "secp256k1.crt"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	secret := base64.StdEncoding.EncodeToString(cert)
	body := "{\"Resources\": {\"A\": {\"Type\": \"AWS::IAM::ServerCertificate\", \"Properties\": {\"CertificateBody\": \"" +
		strings.ReplaceAll(string(cert), "\n", "\\n") + "\"}}},\n\"Copy\": \"" + secret + "\",\n\"Description\": \"" + strings.Repeat("x ", 600_000) + "\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "stack.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, _, err := Scan(dir, builtinSet(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fs, func(f model.Finding) bool { return f.RuleID == "key-ecc" || f.RuleID == "cert-key-ecc" }) {
		t.Errorf("%+v", fs)
	}
}
