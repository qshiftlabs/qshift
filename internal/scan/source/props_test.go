package source

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/qshiftlabs/qshift/internal/walk"
)

func TestConfigAlgorithms(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"src/main/resources/app.properties": "# settings\ncryptoAlg1=DES/ECB/PKCS5Padding\ncryptoAlg2=AES/GCM/NoPadding\nhashAlg1=MD5\nhashAlg2=SHA-256\n" +
			"keypair.algorithm=RSA\nkeypair.size=1024\nbilling.country=EC\n",
		"src/main/java/K.java": "class K {\n  void k() throws Exception {\n    KeyPairGenerator kpg = KeyPairGenerator.getInstance(props.getProperty(\"keypair.algorithm\"));\n" +
			"    kpg.initialize(Integer.parseInt(props.getProperty(\"keypair.size\")));\n    String a = props.getProperty(\"keypair.algorithm\");\n" +
			"    String c = props.getProperty(\"billing.country\");\n  }\n}\n",
		"src/main/java/A.java": "class A {\n  void a() throws Exception {\n    String alg = props.getProperty(\"cryptoAlg1\", \"AES\");\n" +
			"    String ok = props.getProperty(\"cryptoAlg2\");\n    //props.getProperty(\"hashAlg1\")\n  }\n" +
			"  @Value(\"${hashAlg1}\") String h;\n  String g = props.getProperty(\"hashAlg1\"); // qshift:ignore java-config-weak-hash cache key only\n}\n",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o600)
	}
	list, err := walk.List(root, walk.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range ConfigAlgorithms(list, Options{}) {
		s := f.Location.Path + ":" + strconv.Itoa(f.Location.Line) + " " + f.RuleID + " " + f.Algorithm
		if f.KeySize > 0 {
			s += " " + strconv.Itoa(f.KeySize) + " " + string(f.Level)
		}
		if f.Suppressed {
			s += " suppressed"
		}
		got = append(got, s)
	}
	sort.Strings(got)
	want := []string{
		"src/main/java/A.java:3 java-config-weak-cipher DES/ECB/PKCS5Padding",
		"src/main/java/A.java:7 java-config-weak-hash MD5",
		"src/main/java/A.java:8 java-config-weak-hash MD5 suppressed",
		"src/main/java/K.java:3 java-config-classic-key RSA 1024 high",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
