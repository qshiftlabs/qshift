package support

import (
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		product, version string
		ok, ended        bool
		branch           string
	}{
		{"openssl", "1.1.1w", true, true, "1.1.1"},
		{"OpenSSL", "1.0.2k-fips", true, true, "1.0.2"},
		{"openssl", "0.9.8zh", true, true, "0"},
		{"openssl", "3.0.15", true, true, "3.0"},
		{"openssl", "3.4.1", true, true, "3.4"},
		{"openssl", "3.5.4", true, false, "3.5"},
		{"openssl", "4.1.1", true, false, "4.1"},
		{"openssl", "5.0.0", false, false, ""},
		{"mbedtls", "2.28.9", true, true, "2"},
		{"mbedtls", "3.6.2", true, false, "3.6"},
		{"mbedtls", "3.5.0", true, true, "3.5"},
		{"mbedtls", "4.0.0", true, true, "4.0"},
		{"mbedtls", "4.1.0", true, false, "4.1"},
		{"wolfssl", "5.7.0", false, false, ""},
		{"openssl", "latest", false, false, ""},
	}
	for _, c := range cases {
		st, ok := Check(c.product, c.version, now)
		if ok != c.ok || st.Ended != c.ended || st.Branch != c.branch {
			t.Errorf("%s %s: ok %v ended %v branch %q, want %v %v %q", c.product, c.version, ok, st.Ended, st.Branch, c.ok, c.ended, c.branch)
		}
	}
	//the last day of support still counts as supported
	if st, _ := Check("openssl", "3.6.0", time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)); st.Ended {
		t.Error("3.6 ended on its last day")
	}
	if st, _ := Check("openssl", "3.6.0", time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)); !st.Ended {
		t.Error("3.6 still supported after its last day")
	}
}
