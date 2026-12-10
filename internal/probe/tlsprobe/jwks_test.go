package tlsprobe

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func modulus(bits int) string {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return base64.RawURLEncoding.EncodeToString(n.Bytes())
}

func jwksServer(t *testing.T, keys []map[string]any) string {
	t.Helper()
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if keys == nil {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": base, "jwks_uri": base + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	base = srv.URL
	return strings.TrimPrefix(srv.URL, "https://")
}

func TestJWKS(t *testing.T) {
	rsa2048 := map[string]any{"kty": "RSA", "kid": "a", "alg": "RS256", "n": modulus(2048), "e": "AQAB"}
	cases := []struct {
		name  string
		keys  []map[string]any
		rules []string
		wait  bool
	}{
		{"none", nil, nil, false},
		{"classic", []map[string]any{rsa2048, {"kty": "EC", "crv": "P-256", "x": "x", "y": "y"}}, []string{"jwks-key-classic"}, true},
		{"private", []map[string]any{{"kty": "RSA", "n": modulus(2048), "e": "AQAB", "d": "secret"}}, []string{"jwks-private-key"}, false},
		{"shared secret", []map[string]any{{"kty": "oct", "k": "c2VjcmV0"}, rsa2048}, []string{"jwks-private-key", "jwks-key-classic"}, true},
		{"rsa 1024", []map[string]any{{"kty": "RSA", "n": modulus(1024), "e": "AQAB"}}, []string{"jwks-key-weak"}, false},
		{"ml-dsa", []map[string]any{rsa2048, {"kty": "AKP", "alg": "ML-DSA-65", "pub": "p"}}, []string{"jwks-key-pq"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := Probe(jwksServer(t, c.keys), Options{Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			wait := false
			for _, f := range r.Findings(time.Now()) {
				if strings.HasPrefix(f.RuleID, "jwks-") {
					got = append(got, f.RuleID)
					wait = wait || f.Waits()
				}
			}
			if !slices.Equal(got, c.rules) || wait != c.wait {
				t.Errorf("rules %v waits %v, want %v %v (jwks %+v)", got, wait, c.rules, c.wait, r.JWKS)
			}
			if c.keys == nil && r.JWKS != nil {
				t.Errorf("JWKS read without a discovery document")
			}
		})
	}
	if got := (JWK{Kty: "RSA", Bits: 2048}).Name(); got != "RSA-2048" {
		t.Errorf("name %q", got)
	}
}
