package source

import (
	"strconv"
	"strings"
	"testing"
)

func TestParams(t *testing.T) {
	set := builtinSet(t)
	cases := []struct {
		name, file, lang, src string
		want                  []string
	}{
		{"java wrapper", "W.java", "java", "import java.security.MessageDigest;\nclass W {\n    static byte[] digest(String algorithm, byte[] data) throws Exception {\n        return MessageDigest.getInstance(algorithm).digest(data);\n    }\n    void m() throws Exception {\n        byte[] e = digest(\"MD5\", b);\n        byte[] f = digest(\"SHA-384\", b);\n    }\n}\n",
			[]string{"7 java-weak-hash MD5"}},
		{"java overload on one line", "O.java", "java", "import javax.crypto.Cipher;\nclass O {\n    static Object prep() throws Exception { return prep(\"DESede/ECB/PKCS5Padding\"); }\n    static Object prep(String kind) throws Exception {\n        Cipher c = Cipher.getInstance(kind);\n        return c;\n    }\n}\n",
			[]string{"3 java-weak-cipher 3DES"}},
		{"ts default parameter", "a.ts", "javascript", "import { createHash } from \"node:crypto\";\nfunction fp(data: string, algorithm: string = \"sha1\"): string {\n  return createHash(algorithm).update(data).digest(\"hex\");\n}\nconsole.log(fp(\"device-7731\"));\n",
			[]string{"3 js-node-weak-hash SHA-1"}},
		{"py default function", "a.py", "python", "import hashlib\ndef stamp(mode=hashlib.sha1):\n    return mode(b\"x\").hexdigest()\n",
			[]string{"2 py-hashlib-sha1 SHA-1", "3 py-hashlib-sha1 SHA-1"}},
		{"py keyword argument", "a.py", "python", "import hashlib\nclass H:\n    def make(self, data, alg=\"sha384\"):\n        return hashlib.new(alg, data)\nh = H().make(b\"x\", alg=\"md5\")\n",
			[]string{"5 py-hashlib-md5 MD5"}},
		{"py wrapper with a good hash", "a.py", "python", "import hashlib\ndef h(alg, data):\n    return hashlib.new(alg, data)\nx = h(\"sha384\", b)\n", nil},
		{"go constructor passed in", "a.go", "go", "import (\n\t\"crypto/cipher\"\n\t\"crypto/des\"\n)\nfunc load(newBlock func([]byte) (cipher.Block, error)) {\n\tb, _ := newBlock(key)\n\t_ = b\n}\nfunc main() {\n\tload(des.NewTripleDESCipher)\n}\n",
			[]string{"10 go-weak-cipher 3DES"}},
		{"c prototype only", "a.h", "c", "#include <openssl/evp.h>\nconst EVP_MD *pick(const char *name);\nconst EVP_MD *m = pick(\"SHA1\");\n", nil},
	}
	for _, c := range cases {
		var got []string
		for _, f := range ScanFile(c.file, c.lang, []byte(c.src), set.ForLanguage(c.lang)) {
			got = append(got, strconv.Itoa(f.Location.Line)+" "+f.RuleID+" "+f.Algorithm)
			if !strings.Contains(c.src, f.Snippet) {
				t.Errorf("%s: snippet %q is not from the file", c.name, f.Snippet)
			}
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
