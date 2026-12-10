package keyfiles

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/jose"
	"github.com/qshiftlabs/qshift/internal/model"
)

const maxFileKeys = 200

// isJWKFile reports a JSON Web Key file by name: *.jwk, *.jwks, or a .json file with jwk in its name (jwks.json)
func isJWKFile(lower string) bool {
	ext := filepath.Ext(lower)
	return ext == ".jwk" || ext == ".jwks" || ext == ".json" && strings.Contains(lower, "jwk")
}

// jwkFile grades the keys of a JWK or JWKS file, each at the line of its own "kty"
func jwkFile(rel string, content []byte) []model.Finding {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	var one map[string]any
	if json.Unmarshal(content, &doc) != nil {
		return nil
	}
	raw := doc.Keys
	if len(raw) == 0 && json.Unmarshal(content, &one) == nil {
		raw = []map[string]any{one}
	}
	lines := ktyLines(content)
	var out []model.Finding
	for i, k := range jose.ReadKeys(raw, maxFileKeys) {
		line := 1
		if i < len(lines) {
			line = lines[i]
		}
		out = append(out, jwkFindings(model.Location{Path: rel, Line: line}, k)...)
	}
	return out
}

// ktyLines are the line numbers of each "kty" member, in file order
func ktyLines(content []byte) []int {
	var out []int
	for i, line := range bytes.Split(content, []byte("\n")) {
		for n := bytes.Count(line, []byte(`"kty"`)); n > 0; n-- {
			out = append(out, i+1)
		}
	}
	return out
}

func jwkFindings(loc model.Location, k jose.Key) []model.Finding {
	const what = "JSON Web Key"
	if k.Kty == "oct" {
		return []model.Finding{{Kind: model.KindCertificate, Location: loc, Confidence: "high", Snippet: what,
			RuleID: "key-private-in-repo", Level: model.LevelHigh, Algorithm: "shared secret (oct)", Primitive: "mac",
			Description: "Shared secret key (JWK kty oct) stored in the repository: anyone with read access can make valid tokens or MACs",
			Fix:         "Move the secret to a secret store, rotate it, and remove it from the history. If it is a test key, keep it under testdata/ or test/, which are skipped by default."}}
	}
	alg, bits := k.Algorithm()
	if alg == "" {
		return nil
	}
	out := certs.KeyGradeFindings(alg, bits, loc, what)
	if k.Private {
		out = append(out, certs.PrivateKeyFinding(loc, alg, what))
	}
	return out
}
