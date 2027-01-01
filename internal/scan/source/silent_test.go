package source

import (
	"slices"
	"strings"
	"testing"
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
