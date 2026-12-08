package tlsprobe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
)

// JWKS is the public key set a site publishes for checking its login tokens (OpenID Connect, OAuth)
type JWKS struct {
	URI  string `json:"uri"`
	Keys []JWK  `json:"keys"`
}

// JWK is one key of a JWKS
type JWK struct {
	Kid     string `json:"kid,omitempty"`
	Kty     string `json:"kty"`
	Alg     string `json:"alg,omitempty"`
	Crv     string `json:"crv,omitempty"`
	Bits    int    `json:"bits,omitempty"`
	Private bool   `json:"private,omitempty"`
}

// WaitJOSE is the Finding.WaitingOn of classic token signing keys: no post-quantum JWT signatures in common use yet.
const WaitJOSE = "identity providers and JWT libraries"

const (
	maxJWKSBytes   = 256 << 10
	maxJWKSTimeout = 5 * time.Second
	maxJWKSKeys    = 50
)

// the documented discovery documents; no subdomain guessing
var discoveryPaths = []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}

// detectJWKS reads the token signing keys the site publishes, if it publishes any; any failure leaves JWKS nil
func detectJWKS(res *Result, addr string, opts Options) {
	timeout := min(opts.Timeout, maxJWKSTimeout)
	d := *opts.Dialer
	d.Timeout = timeout
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // only public keys are read
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
			Proxy:               nil,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" {
				return errors.New("redirect not followed")
			}
			return nil
		},
	}
	host := opts.ServerName
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	for _, p := range discoveryPaths {
		var doc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if getJSON(client, "https://"+host+p, &doc) != nil || doc.JWKSURI == "" {
			continue
		}
		u, err := url.Parse(doc.JWKSURI)
		if err != nil || u.Scheme != "https" {
			continue
		}
		var set struct {
			Keys []map[string]any `json:"keys"`
		}
		if getJSON(client, u.String(), &set) != nil || len(set.Keys) == 0 {
			continue
		}
		res.JWKS = &JWKS{URI: u.String(), Keys: readKeys(set.Keys)}
		return
	}
}

func getJSON(client *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "qshift-probe")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(v)
}

// private and secret parts a public key set must never carry
var privateFields = []string{"d", "p", "q", "dp", "dq", "qi", "k", "priv"}

func readKeys(raw []map[string]any) []JWK {
	var out []JWK
	for _, m := range raw {
		if len(out) == maxJWKSKeys {
			break
		}
		s := func(k string) string { v, _ := m[k].(string); return v }
		k := JWK{Kid: s("kid"), Kty: s("kty"), Alg: s("alg"), Crv: s("crv")}
		if k.Kty == "" {
			continue
		}
		for _, f := range privateFields {
			if _, ok := m[f]; ok {
				k.Private = true
			}
		}
		if k.Kty == "oct" {
			k.Private = true
		}
		if k.Kty == "RSA" {
			if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s("n"), "=")); err == nil {
				k.Bits = new(big.Int).SetBytes(b).BitLen()
			}
		}
		out = append(out, k)
	}
	return out
}

// name is a short label of a key: RSA-2048, EC P-256, Ed25519, ML-DSA-65
func (k JWK) name() string {
	switch {
	case k.Kty == "RSA" && k.Bits > 0:
		return fmt.Sprintf("RSA-%d", k.Bits)
	case k.Kty == "EC" || k.Kty == "OKP":
		if k.Crv != "" {
			return k.Crv
		}
	case k.Kty == "AKP" || strings.HasPrefix(k.Alg, "ML-DSA"):
		if k.Alg != "" {
			return k.Alg
		}
	}
	return k.Kty
}

func (k JWK) postQuantum() bool {
	return k.Kty == "AKP" || strings.HasPrefix(k.Alg, "ML-DSA") || strings.HasPrefix(k.Alg, "SLH-DSA")
}

func uniq(xs []string) string {
	var out []string
	seen := map[string]bool{}
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return strings.Join(out, ", ")
}

// jwksFindings grades the token signing keys
func (r *Result) jwksFindings(add func(id string, lvl model.Level, alg, prim, desc, fix string) *model.Finding) {
	if r.JWKS == nil {
		return
	}
	var priv, weak, classic, pq []string
	for _, k := range r.JWKS.Keys {
		switch {
		case k.Private:
			priv = append(priv, k.name())
		case k.postQuantum():
			pq = append(pq, k.name())
		case k.Kty == "RSA" && k.Bits > 0 && k.Bits < model.MinClassicKeyBits:
			weak = append(weak, k.name())
		default:
			classic = append(classic, k.name())
		}
	}
	at := " (published at " + r.JWKS.URI + ")"
	if len(priv) > 0 {
		add("jwks-private-key", model.LevelHigh, uniq(priv), "signature", "The public key set for login tokens"+at+" also contains private or shared secret key material: anyone can sign valid tokens today",
			"Remove the private parts (d, p, q, k...) from the published key set at once, and replace those keys: treat them as leaked.")
	}
	if len(weak) > 0 {
		add("jwks-key-weak", model.LevelHigh, uniq(weak), "signature", "Login tokens are checked with RSA keys under 2048 bits"+at+", which can be broken today",
			"Rotate to RSA-2048 or larger, or to ES256 / EdDSA, in the identity provider's signing key settings.")
	}
	if len(classic) > 0 && len(pq) == 0 {
		f := add("jwks-key-classic", model.LevelCritical, uniq(classic), "signature", "Login tokens are signed with classic keys ("+uniq(classic)+")"+at+": a future quantum computer could forge them",
			"Nothing to change now: post-quantum JWT signatures (ML-DSA for JOSE) are still an IETF draft and not offered by common identity providers. Keep signing keys rotating automatically, so the switch is a normal key rotation.")
		f.WaitingOn = WaitJOSE
	}
	if len(pq) > 0 {
		add("jwks-key-pq", model.LevelOK, uniq(pq), "signature", "The published login token keys"+at+" include post-quantum ones ("+uniq(pq)+")", "")
	}
}
