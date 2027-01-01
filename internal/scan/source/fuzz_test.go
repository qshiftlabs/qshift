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
