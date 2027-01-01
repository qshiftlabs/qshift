package source

import (
	"strings"
	"testing"
)

// FuzzDeviceFiles feeds broken device and cloud files to the scan: nothing may panic, and a secret next to a
// setting may not reach a snippet
func FuzzDeviceFiles(f *testing.F) {
	for _, s := range []string{
		"/ip ipsec profile\nadd dh-group=modp1024 enc-algorithm=\\\n    3des secret=abc\n",
		"config vpn ipsec phase1-interface\n edit a\n  set proposal 3des-md5\n  set dhgrp 2\n",
		"<ike-crypto-profiles><!-- x --><member>group2</member></ike-crypto-profiles><ike-crypto-profile>d</ike-crypto-profile>",
		"ltm cipher rule r {\n dh-groups \"P256\"\n}\nltm profile client-ssl p { passphrase x options { no-tlsv1.3 } }\n",
		"security { ike { proposal p { dh-group group2; } } }\nset snmp v3 usm local-engine user u authentication-md5\n",
		"{\"versionTemplate\": {\"algorithm\": \"RSA_SIGN_PSS_2048_SHA256\"}, \"kty\": \"RSA\", \"key_size\": 2048}",
	} {
		f.Add(s, uint8(0), uint8(0))
	}
	set := builtinSet(f)
	names := []string{"a.rsc", "a.conf", "a.xml", "a.json", "a.bicep", "a.scf"}
	const secret = "ZQXVALUE"
	forms := []string{"secret=" + secret, "\"password\":\"" + secret + "\"", "<key>" + secret + "</key>", "preshared-key " + secret + " ",
		"passphrase \"" + secret + "\"", "client_secret: '" + secret + "'"}
	f.Fuzz(func(t *testing.T, body string, name, form uint8) {
		n := names[int(name)%len(names)]
		lang := LanguageOf(n)
		if lang == "" {
			lang = maybeByContent(n)
		}
		lines := strings.Split(body, "\n")
		for i := range lines {
			lines[i] += " " + forms[int(form)%len(forms)]
		}
		for _, text := range []string{body, strings.Join(lines, "\n")} {
			knownContent(lang, []byte(text))
			hasTLSSettings(n, lang, []byte(text))
			for _, fd := range ScanFile(n, lang, []byte(text), set.ForLanguage(lang)) {
				if strings.Contains(fd.Snippet, secret) && !strings.Contains(body, secret) {
					t.Errorf("%s: secret in snippet %q", n, fd.Snippet)
				}
				if fd.Location.Line < 1 || fd.Location.Line > len(lines) {
					t.Errorf("line %d of %d", fd.Location.Line, len(lines))
				}
			}
		}
	})
}

// code files: no crash, lines and columns inside the file, and the text without comments differs only by blanks
func FuzzCodeFiles(f *testing.F) {
	for _, s := range []string{
		"import hashlib\ndef f(\n  data,\n  alg=\"md5\", # x\n):\n  return hashlib.new(alg, data)\nf(\n 1,\n \"sha1\")\n",
		"import java.security.MessageDigest;\nclass A { String a = \"MD5\"; /* x\n */ void f() { MessageDigest\n .getInstance(this.a); } }\n",
		"<?php\n$a = <<<EOT\n/*\nEOT;\n#[X] function h() { return md5(openssl_digest($x, 'md5')); }\n",
		"const crypto = require('crypto');\nconst r = /[/*]+/g; const s = `a\n/* ${crypto.createHash('md5')}`; // b\n",
		"use rsa::RsaPrivateKey;\nstruct S {\n #[cfg(test)]\n a: u8,\n}\nfn f() { RsaPrivateKey::new(&mut r, 2048); }\n",
		"FROM x\nRUN keytool -genkeypair -keyalg RSA \\\n # c\n && echo \"x\"\n",
		"kind: ConfigMap\ndata:\n  nginx.conf: |\n    ssl_protocols TLSv1;\n---\na:\n  - b\n",
	} {
		f.Add(s, uint8(0))
	}
	set := builtinSet(f)
	names := []string{"a.py", "A.java", "a.php", "a.js", "a.rs", "Dockerfile", "a.yaml", "a.go", "a.cs", "a.c", "a.rb", "a.tf", "a.lua", "nginx.conf"}
	f.Fuzz(func(t *testing.T, body string, name uint8) {
		n := names[int(name)%len(names)]
		lang := LanguageOf(n)
		lines := SplitLines([]byte(body))
		_, code, _ := splitComments(commentKey(n, lang), lines)
		for i, c := range code {
			if len(c) > len(lines[i]) {
				t.Fatalf("%s: line %d got longer", n, i+1)
			}
			for k := range len(c) {
				if c[k] != ' ' && c[k] != lines[i][k] {
					t.Fatalf("%s: line %d changed: %q from %q", n, i+1, c, lines[i])
				}
			}
		}
		fs := ScanFile(n, lang, []byte(body), set.ForLanguage(lang))
		fs = append(fs, scanConfigMap(n, []byte(body), set.ForLanguage(ConfLanguage))...)
		if lang == "rust" {
			fs = rustInlineTests(fs, []byte(body), false, false)
		}
		for _, fd := range fs {
			if fd.Location.Line < 1 || fd.Location.Line > len(lines) {
				t.Errorf("line %d of %d", fd.Location.Line, len(lines))
			}
		}
	})
}
