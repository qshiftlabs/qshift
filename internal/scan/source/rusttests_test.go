package source

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRustTestLines(t *testing.T) {
	src := `use libp2p::{noise, tcp, yamux};

fn build() {
    let s = "}";
    let c = '}';
    let b = b.with_tcp(tcp::Config::default(), noise::Config::new, yamux::Config::default);
}

#[cfg(test)]
mod tests {
    use super::*;
    // a } in a comment
    /* and { in a block */
    fn helper<'a>(x: &'a str) -> char { '{' }
    #[test]
    fn t() {
        let t = noise::Config::new(&k).unwrap();
    }
}

#[cfg(all(test, feature = "x"))]
mod more;

fn after() {}
`
	lines := SplitLines([]byte(src))
	in := rustTestLines(lines)
	var marked []string
	for i, b := range in {
		if b {
			marked = append(marked, strconv.Itoa(i+1))
		}
	}
	//lines 9-19 are the test module, 21-22 the module in its own file
	want := "9,10,11,12,13,14,15,16,17,18,19,21,22"
	if got := strings.Join(marked, ","); got != want {
		t.Errorf("marked lines %s, want %s", got, want)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "net.rs"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	set := builtinSet(t)
	fs, _, err := Scan(root, set, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Location.Line != 6 || fs[0].RuleID != "rust-libp2p-noise" {
		t.Errorf("default scan: %v", fs)
	}
	fs, _, _ = Scan(root, set, Options{Tests: true})
	if len(fs) != 2 || fs[0].Suppressed || !fs[1].Suppressed || fs[1].SuppressReason != TestReason {
		t.Errorf("--tests: %+v", fs)
	}
	fs, _, _ = Scan(root, set, Options{NoDefaultIgnores: true})
	if len(fs) != 2 || fs[1].Suppressed {
		t.Errorf("--no-default-ignores: %+v", fs)
	}
}

func TestRustTestModuleFiles(t *testing.T) {
	const use = "use libp2p::noise;\nfn f() { let c = noise::Config::new(&k).unwrap(); }\n"
	files := map[string]string{
		"src/lib.rs":              "#[cfg(test)]\n#[allow(unused_mut)]\nmod tests;\nmod real;\npub mod net;\n" + use,
		"src/tests.rs":            use,
		"src/real.rs":             use,
		"src/net.rs":              "#[cfg(any(test, feature = \"_test_utils\"))] pub mod helpers;\n#[cfg(test)]\n#[path = \"other.rs\"]\nmod moved;\n",
		"src/net/helpers.rs":      use,
		"src/net/helpers/deep.rs": use,
		"src/net/other.rs":        use,
		"src/net/real.rs":         use,
		"src/testsx.rs":           use,
	}
	root := t.TempDir()
	for rel, src := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set := builtinSet(t)
	paths := func(o Options) string {
		fs, _, err := Scan(root, set, o)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range fs {
			s := f.Location.Path
			if f.Suppressed {
				s += "(test)"
			}
			out = append(out, s)
		}
		return strings.Join(out, ",")
	}
	//the #[path] module is left as it is
	if got, want := paths(Options{}), "src/lib.rs,src/net/other.rs,src/net/real.rs,src/real.rs,src/testsx.rs"; got != want {
		t.Errorf("default scan: %s, want %s", got, want)
	}
	if got, want := paths(Options{Tests: true}), "src/lib.rs,src/net/helpers.rs(test),src/net/helpers/deep.rs(test),src/net/other.rs,src/net/real.rs,src/real.rs,src/tests.rs(test),src/testsx.rs"; got != want {
		t.Errorf("--tests: %s, want %s", got, want)
	}
	if got := paths(Options{NoDefaultIgnores: true}); strings.Contains(got, "(test)") || strings.Count(got, ",") != 7 {
		t.Errorf("--no-default-ignores: %s", got)
	}
}

func TestRustCfgTestField(t *testing.T) {
	body := "use rsa::RsaPrivateKey;\npub struct S {\n    key: RsaPrivateKey,\n    #[cfg(test)]\n    calls: HashMap<u8, usize>,\n}\nenum E {\n    A,\n    #[cfg(test)]\n    B\n}\nimpl S {\n    pub fn new() -> Self {\n        let k = RsaPrivateKey::new(&mut rng, 2048).unwrap();\n    }\n}\n#[cfg(any(test, feature = \"legacy\"))]\npub fn k() {\n    RsaPrivateKey::new(&mut rng, 1024);\n}\n#[cfg(test)]\nmod tests {\n    fn t() { RsaPrivateKey::new(&mut rng, 512); }\n}\n"
	in := rustTestLines(SplitLines([]byte(body)))
	for n, want := range map[int]bool{4: true, 5: true, 6: false, 9: true, 10: true, 14: false, 19: false, 23: true} {
		if in[n-1] != want {
			t.Errorf("line %d: %v, want %v", n, in[n-1], want)
		}
	}
}

func TestIsRustCfgTest(t *testing.T) {
	for l, want := range map[string]bool{
		"#[cfg(test)]": true, "#[cfg(all(test, unix))]": true, "#[cfg(any(test, fuzzing))]": true, "#[cfg(any(test, feature = \"testutils\"))]": true,
		"#[cfg(any(test, ldk_bench))]": true, "#[cfg(any(test, feature = \"_test_utils\", all(ldk_test_vectors, feature = \"grind_signatures\")))]": true,
		"#[cfg(any(test, feature = \"attestation\"))]": false, "#[cfg(any(test, feature = \"legacy\"))]": false, "#[cfg(any(test, unix))]": false,
	} {
		if isRustCfgTest(l) != want {
			t.Errorf("%s: want %v", l, want)
		}
	}
	body := "#[cfg(test)]\nfn t<\n    T: A,\n    U: B,\n>(a: T) where T: A, U: B {\n    RsaPrivateKey::new(&mut rng, 2048);\n}\nfn k() {}\n"
	if in := rustTestLines(SplitLines([]byte(body))); !in[5] || in[7] {
		t.Errorf("got %v", in)
	}
}
