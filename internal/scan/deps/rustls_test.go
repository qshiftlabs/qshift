package deps

import "testing"

func TestRustlsRingOnly(t *testing.T) {
	cases := []struct {
		version, features string
		noDefault, want   bool
	}{
		{"0.23.20", `["ring", "std"]`, true, true},
		{"0.23.20", `["ring", "aws_lc_rs"]`, true, false},
		{"0.23.20", `["std"]`, true, false},
		{"0.23.20", `["ring"]`, false, false},
		{"0.24.0-dev.3", `["ring"]`, true, false},
		{"", `["ring"]`, true, false},
		{"0.21", `['ring']`, true, true},
	}
	for _, c := range cases {
		if got := rustlsRingOnly(c.version, c.noDefault, c.features); got != c.want {
			t.Errorf("rustlsRingOnly(%q, %v, %s) = %v, want %v", c.version, c.noDefault, c.features, got, c.want)
		}
	}
}

func TestSetupFiles(t *testing.T) {
	py := []byte("setup(\n    install_requires=[\n        \"cryptography>=49.0.0,<52\",\n        \"six\",\n    ],\n)\nprint(\"pycrypto\")\n")
	f := &file{lines: splitLines(py)}
	parseSetupPy(f, py)
	if len(f.deps) != 2 || f.deps[0].name != "cryptography" || f.deps[0].line != 3 || f.deps[1].name != "six" {
		t.Errorf("setup.py: %+v", f.deps)
	}
	cfg := []byte("[metadata]\nname = x\n\n[options]\ninstall_requires =\n    pycryptodome>=3.9\n    requests\npython_requires = >=3.8\n\n[options.extras_require]\nfast = pycryptodomex==4.6.0\n")
	f = &file{lines: splitLines(cfg)}
	parseSetupCfg(f, cfg)
	if len(f.deps) != 3 || f.deps[0].name != "pycryptodome" || f.deps[2].name != "pycryptodomex" || !f.deps[2].exact {
		t.Errorf("setup.cfg: %+v", f.deps)
	}
}
