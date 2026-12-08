package attest

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixtureSeed is public test data (bytes 0..31), shared with the website's tests so each side checks the other's signatures
func fixtureSeed() []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = byte(i)
	}
	return s
}

func fixtureKey(t *testing.T) Key {
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), fixtureSeed())
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey()
	return Key{ID: KeyID(pk.Bytes()), Key: pk}
}

func sample() Statement {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	return Statement{
		Type: StatementType, Issuer: "QShift Labs",
		Subject:  Subject{Workspace: "acme", Repo: "acme/telemetry", Commit: "abc123", Branch: "main"},
		Scan:     ScanInfo{ID: "scan-1", ScannedAt: at, ToolVersion: "0.1.0", Files: 120, Profile: "cnsa2"},
		Result:   Result{Grade: "C", Critical: 2, High: 0, Medium: 1, OK: 4},
		IssuedAt: at, ExpiresAt: at.Add(90 * 24 * time.Hour),
		VerifyURL: "https://qshiftlabs.com/v/acme/acme/telemetry", Scope: "test",
	}
}

func TestSignVerify(t *testing.T) {
	payload, _ := json.Marshal(sample())
	env, err := Sign(fixtureSeed(), payload)
	if err != nil {
		t.Fatal(err)
	}
	st, id, err := Verify(env, []Key{fixtureKey(t)})
	if err != nil || st.Result.Grade != "C" || st.Subject.Repo != "acme/telemetry" || id != fixtureKey(t).ID {
		t.Fatalf("verify: %v %+v %s", err, st, id)
	}

	var e Envelope
	_ = json.Unmarshal(env, &e)
	changed, _ := json.Marshal(sample())
	changed = []byte(strings.Replace(string(changed), `"grade":"C"`, `"grade":"A"`, 1))
	e.Payload = base64.StdEncoding.EncodeToString(changed)
	tampered, _ := json.Marshal(e)
	if _, _, err := Verify(tampered, []Key{fixtureKey(t)}); err == nil {
		t.Error("a changed grade still verified")
	}
	if _, _, err := Verify(env, EmbeddedKeys()); err == nil {
		t.Error("the test key was accepted by the built-in QShift Labs key")
	}

	//a plain ML-DSA signature over the same bytes, without the statement context, must not pass
	sk, _ := mldsa.NewPrivateKey(mldsa.MLDSA87(), fixtureSeed())
	sig, _ := sk.Sign(nil, PAE(PayloadType, payload), &mldsa.Options{})
	e = Envelope{PayloadType: PayloadType, Payload: base64.StdEncoding.EncodeToString(payload), Signatures: []Signature{{KeyID: fixtureKey(t).ID, Sig: base64.StdEncoding.EncodeToString(sig)}}}
	noCtx, _ := json.Marshal(e)
	if _, _, err := Verify(noCtx, []Key{fixtureKey(t)}); err == nil {
		t.Error("a signature without the context string verified")
	}
}

func TestEmbeddedKey(t *testing.T) {
	keys := EmbeddedKeys()
	if len(keys) != 1 || keys[0].ID != "6eefe568d586337a" {
		t.Fatalf("embedded keys: %+v", keys)
	}
}

// the website (TypeScript, @noble/post-quantum) signed this one: Go must accept it
func TestWebsiteSignedFixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "attest", "web-signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := Verify(data, []Key{fixtureKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if st.Subject.Repo != "acme/telemetry" || st.Result.Grade != "C" {
		t.Errorf("statement: %+v", st)
	}
}

// QSHIFT_WRITE_FIXTURES=1 go test ./internal/attest writes the Go-signed fixture the website tests check
func TestWriteGoFixture(t *testing.T) {
	if os.Getenv("QSHIFT_WRITE_FIXTURES") == "" {
		t.Skip("set QSHIFT_WRITE_FIXTURES=1 to write testdata/attest/go-signed.json")
	}
	payload, _ := json.Marshal(sample())
	env, err := Sign(fixtureSeed(), payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("..", "..", "testdata", "attest", "go-signed.json"), append(env, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// the website signed this cancellation list: Go must accept it while current, and refuse it a day later
func TestWebsiteRevocations(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "attest", "web-revoked.json"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	list, err := VerifyRevocations(data, []Key{fixtureKey(t)}, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if list.Find("scan-1") == nil || list.Find("scan-2") != nil {
		t.Errorf("list: %+v", list)
	}
	if _, err := VerifyRevocations(data, []Key{fixtureKey(t)}, at.Add(25*time.Hour)); err == nil {
		t.Error("a list older than a day was accepted")
	}
	//a statement signature must not pass as a list signature
	st, _ := os.ReadFile(filepath.Join("..", "..", "testdata", "attest", "web-signed.json"))
	var e Envelope
	_ = json.Unmarshal(st, &e)
	e.PayloadType = RevocationsPayloadType
	swapped, _ := json.Marshal(e)
	if _, err := VerifyRevocations(swapped, []Key{fixtureKey(t)}, at); err == nil {
		t.Error("a statement signature passed as a cancellation list")
	}
}

func TestChecksumsNotAStatement(t *testing.T) {
	env, err := SignChecksums(fixtureSeed(), []byte("abc  qshift_linux_amd64.tar.gz\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChecksums(env, []Key{fixtureKey(t)}); err != nil {
		t.Fatal(err)
	}
	var e Envelope
	_ = json.Unmarshal(env, &e)
	e.PayloadType = PayloadType
	swapped, _ := json.Marshal(e)
	if _, _, err := Verify(swapped, []Key{fixtureKey(t)}); err == nil {
		t.Error("a release signature passed as a statement")
	}
}
