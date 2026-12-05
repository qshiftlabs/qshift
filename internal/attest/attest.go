// Package attest reads and checks the signed readiness statements the QShift Labs website issues:
// a DSSE envelope around a JSON statement, signed with ML-DSA-87 (FIPS 204)
package attest

import (
	"crypto/mldsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PayloadType is the DSSE payload type of a readiness statement
const PayloadType = "application/vnd.qshift.statement+json"

// Context is the ML-DSA context string, so these signatures cannot be reused for anything else
const Context = "qshift-statement-v1"

// StatementType is the value of Statement.Type for version 1
const StatementType = "https://qshiftlabs.com/statement/v1"

// RevocationsPayloadType, RevocationsContext and RevocationsType are the same for the signed list of cancelled statements
const (
	RevocationsPayloadType = "application/vnd.qshift.revocations+json"
	RevocationsContext     = "qshift-revocations-v1"
	RevocationsType        = "https://qshiftlabs.com/revocations/v1"
)

// RevocationsPath is where the issuer serves the list, next to the verify pages
const RevocationsPath = "/.well-known/qshift-revoked.json"

// maxListAge is how old a cancellation list may be, so an old copy cannot hide a newer cancellation
const maxListAge = 24 * time.Hour

//go:embed keys/qshiftlabs.pub
var embeddedKeys string

// Envelope is a DSSE envelope
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Statement is what the website signs for one scan
type Statement struct {
	Type    string   `json:"_type"`
	Issuer  string   `json:"issuer"`
	Subject Subject  `json:"subject"`
	Scan    ScanInfo `json:"scan"`
	Result  Result   `json:"result"`
	// Assurance says how the result reached QShift Labs; empty in statements before 2026-12-04,
	// which were all self-reported
	Assurance string    `json:"assurance,omitempty"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	VerifyURL string    `json:"verifyUrl"`
	Scope     string    `json:"scope"`
}

// AssuranceText explains an assurance value in one sentence.
func AssuranceText(a string) string {
	switch a {
	case "verified":
		return "verified: the QShift Labs scan workflow scanned this commit on a GitHub machine, checked by GitHub's signed token; the owner could not change the result"
	case "", "self-reported":
		return "self-reported: the owner ran the scan and uploaded the result; QShift Labs signed what it received and did not run the scan itself"
	}
	return a
}

// Subject names what was scanned
type Subject struct {
	Workspace string `json:"workspace"`
	Repo      string `json:"repo"`
	Commit    string `json:"commit,omitempty"`
	Branch    string `json:"branch,omitempty"`
	// Source is the repository a verified scan came from
	Source string `json:"source,omitempty"`
	// Run is the GitHub Actions run of a verified scan
	Run string `json:"run,omitempty"`
}

// ScanInfo describes the scan run
type ScanInfo struct {
	ID          string    `json:"id"`
	ScannedAt   time.Time `json:"scannedAt"`
	ToolVersion string    `json:"toolVersion,omitempty"`
	Files       int       `json:"files"`
	Profile     string    `json:"profile"`
	// Code is the short check code people enter at /verify on the website
	Code string `json:"code,omitempty"`
	// Excluded are the ignore patterns the repository's own config applied
	Excluded []string `json:"excluded,omitempty"`
}

// Result is the grade and the finding counts
type Result struct {
	Grade      string `json:"grade"`
	Critical   int    `json:"critical"`
	High       int    `json:"high"`
	Medium     int    `json:"medium"`
	Info       int    `json:"info"`
	OK         int    `json:"ok"`
	Suppressed int    `json:"suppressed"`
	// Waiting counts quantum-vulnerable findings nobody can fix yet; not in Critical
	Waiting int `json:"waiting,omitempty"`
	// LevelChanges counts findings whose level the repository's own config changed
	LevelChanges int `json:"levelChanges,omitempty"`
}

// Key is a public key that may sign statements
type Key struct {
	ID  string
	Key *mldsa.PublicKey
}

// PAE is the DSSE pre-authentication encoding that is signed
func PAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

// KeyID is the first 16 hex characters of the SHA-256 of the public key bytes
func KeyID(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// ParseKey reads a public key file: one base64 line, # comments allowed
func ParseKey(text string) (Key, error) {
	var b64 string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			b64 += line
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return Key{}, fmt.Errorf("public key is not base64: %w", err)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return Key{}, fmt.Errorf("not an ML-DSA-87 public key: %w", err)
	}
	return Key{ID: KeyID(raw), Key: pk}, nil
}

// EmbeddedKeys are the QShift Labs signing keys built into this binary
func EmbeddedKeys() []Key {
	k, err := ParseKey(embeddedKeys)
	if err != nil {
		panic("embedded signing key: " + err.Error())
	}
	return []Key{k}
}

// Revocations is the signed list of cancelled statements that have not expired yet
type Revocations struct {
	Type     string    `json:"_type"`
	Issuer   string    `json:"issuer"`
	IssuedAt time.Time `json:"issuedAt"`
	Revoked  []Revoked `json:"revoked"`
}

// Revoked is one cancelled statement
type Revoked struct {
	Scan      string    `json:"scan"`
	RevokedAt time.Time `json:"revokedAt"`
}

// open checks the envelope signature and returns the signed payload and the key id
func open(data []byte, payloadType, context string, keys []Key) ([]byte, string, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, "", fmt.Errorf("not a signed envelope: %w", err)
	}
	if env.PayloadType != payloadType {
		return nil, "", fmt.Errorf("payload type %q, want %q", env.PayloadType, payloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, "", errors.New("payload is not base64")
	}
	msg := PAE(env.PayloadType, payload)
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for _, k := range keys {
			if k.ID == s.KeyID && mldsa.Verify(k.Key, msg, sig, &mldsa.Options{Context: context}) == nil {
				return payload, k.ID, nil
			}
		}
	}
	return nil, "", errors.New("no valid signature from a known QShift Labs key")
}

// Verify checks the envelope against the keys and returns the statement and the key id that signed it
func Verify(data []byte, keys []Key) (*Statement, string, error) {
	payload, keyID, err := open(data, PayloadType, Context, keys)
	if err != nil {
		return nil, "", err
	}
	var st Statement
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, "", fmt.Errorf("signed payload is not a statement: %w", err)
	}
	if st.Type != StatementType {
		return nil, "", fmt.Errorf("statement type %q is not supported", st.Type)
	}
	return &st, keyID, nil
}

// VerifyRevocations checks a signed cancellation list and that it is current
func VerifyRevocations(data []byte, keys []Key, now time.Time) (*Revocations, error) {
	payload, _, err := open(data, RevocationsPayloadType, RevocationsContext, keys)
	if err != nil {
		return nil, err
	}
	var r Revocations
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("signed payload is not a cancellation list: %w", err)
	}
	if r.Type != RevocationsType {
		return nil, fmt.Errorf("list type %q is not supported", r.Type)
	}
	if age := now.Sub(r.IssuedAt); age > maxListAge || age < -time.Hour {
		return nil, fmt.Errorf("cancellation list was signed %s, not within the last day", r.IssuedAt.Format(time.RFC3339))
	}
	return &r, nil
}

// Find returns the cancellation of the scan, if there is one
func (r *Revocations) Find(scanID string) *Revoked {
	for i := range r.Revoked {
		if r.Revoked[i].Scan == scanID {
			return &r.Revoked[i]
		}
	}
	return nil
}

// Sign makes an envelope with the key from seed; the website does the same in TypeScript
func Sign(seed []byte, payload []byte) ([]byte, error) {
	return sign(seed, payload, PayloadType, Context)
}

// SignRevocations signs a cancellation list (tests and fixtures; the website signs the real one)
func SignRevocations(seed []byte, payload []byte) ([]byte, error) {
	return sign(seed, payload, RevocationsPayloadType, RevocationsContext)
}

func sign(seed, payload []byte, payloadType, context string) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, err
	}
	sig, err := sk.Sign(nil, PAE(payloadType, payload), &mldsa.Options{Context: context})
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: KeyID(sk.PublicKey().Bytes()), Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
}

// ChecksumsPayloadType and ChecksumsContext are for the signed checksums.txt of a release
const (
	ChecksumsPayloadType = "application/vnd.qshift.checksums+txt"
	ChecksumsContext     = "qshift-release-v1"
)

// PayloadTypeOf returns the payload type of an envelope without checking it
func PayloadTypeOf(data []byte) string {
	var env Envelope
	if json.Unmarshal(data, &env) != nil {
		return ""
	}
	return env.PayloadType
}

// SignChecksums signs the checksums.txt of a release
func SignChecksums(seed []byte, checksums []byte) ([]byte, error) {
	return sign(seed, checksums, ChecksumsPayloadType, ChecksumsContext)
}

// VerifyChecksums checks a signed checksums.txt and returns its text and the key id
func VerifyChecksums(data []byte, keys []Key) ([]byte, string, error) {
	return open(data, ChecksumsPayloadType, ChecksumsContext, keys)
}
