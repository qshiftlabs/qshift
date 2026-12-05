package sarif

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

func TestWrite(t *testing.T) {
	rs, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	res := &model.ScanResult{Tool: "qshift", Version: "test", Findings: []model.Finding{
		{RuleID: "cs-rsa", Level: model.LevelCritical, Algorithm: "RSA", KeySize: 2048, Location: model.Location{Path: "a/B.cs", Line: 8, Column: 25}, Snippet: "RSA.Create(2048)"},
		{RuleID: "py-hashlib-md5", Level: model.LevelHigh, Algorithm: "MD5", Location: model.Location{Path: "x.py", Line: 3, Column: 1}, Suppressed: true, SuppressReason: "checksum"},
		{RuleID: "cs-rsa", Level: model.LevelCritical, Algorithm: "RSA", Location: model.Location{Path: "a/C.cs", Line: 1, Column: 1}},
	}}
	var buf bytes.Buffer
	if err := Write(&buf, res, set); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID       string `json:"ruleId"`
				RuleIndex    int    `json:"ruleIndex"`
				Level        string `json:"level"`
				Suppressions []struct {
					Kind string `json:"kind"`
				} `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("version %q, runs %d", doc.Version, len(doc.Runs))
	}
	r := doc.Runs[0]
	if len(r.Tool.Driver.Rules) != 2 || len(r.Results) != 3 {
		t.Fatalf("rules %d, results %d", len(r.Tool.Driver.Rules), len(r.Results))
	}
	for _, res := range r.Results {
		if r.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", res.RuleIndex, res.RuleID)
		}
	}
	if r.Results[0].Level != "error" || r.Tool.Driver.Rules[0].Properties["security-severity"] != "9.0" {
		t.Error("level / security-severity mapping")
	}
	if len(r.Results[1].Suppressions) != 1 || r.Results[1].Suppressions[0].Kind != "inSource" {
		t.Error("suppression not written")
	}
}

func TestURIs(t *testing.T) {
	res := &model.ScanResult{Findings: []model.Finding{
		{RuleID: "py-hashlib-md5", Level: model.LevelHigh, Algorithm: "MD5", Location: model.Location{Path: "src/my file#1?.py", Line: 3}},
		{RuleID: "py-hashlib-md5", Level: model.LevelHigh, Algorithm: "MD5", Location: model.Location{Path: "c:x/100%.py", Line: 1}},
		{RuleID: "tls-no-tls13", Level: model.LevelHigh, Algorithm: "TLS 1.2", Location: model.Location{Endpoint: "tls://h.example:443"}},
		{RuleID: "ssh-no-pq-kex", Level: model.LevelCritical, Algorithm: "curve25519-sha256", Location: model.Location{Endpoint: "ssh://[2001:db8::1]:22"}},
	}}
	rs0, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs0)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Write(&buf, res, set); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI       string `json:"uri"`
							URIBaseID string `json:"uriBaseId"`
						} `json:"artifactLocation"`
						Region *struct{} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	want := []string{"src/my%20file%231%3F.py", "c%3Ax/100%25.py", "tls://h.example:443", "ssh://[2001:db8::1]:22"}
	rs := doc.Runs[0].Results
	if len(rs) != len(want) {
		t.Fatalf("results %d", len(rs))
	}
	for i, w := range want {
		al := rs[i].Locations[0].PhysicalLocation
		if al.ArtifactLocation.URI != w {
			t.Errorf("uri %q, want %q", al.ArtifactLocation.URI, w)
		}
		endpoint := i >= 2
		if endpoint != (al.ArtifactLocation.URIBaseID == "") || endpoint != (al.Region == nil) {
			t.Errorf("%s: uriBaseId %q, region %v", w, al.ArtifactLocation.URIBaseID, al.Region)
		}
	}
}

func TestEffectiveLevels(t *testing.T) {
	rs, err := rules.Load(rulefiles.FS)
	if err != nil {
		t.Fatal(err)
	}
	set, err := rules.NewSet(rs)
	if err != nil {
		t.Fatal(err)
	}
	res := &model.ScanResult{Findings: []model.Finding{
		//downgraded by usedforsecurity=False: the alert must not be high
		{RuleID: "py-hashlib-md5", Level: model.LevelInfo, Algorithm: "MD5", Location: model.Location{Path: "x.py", Line: 3}},
		{RuleID: "go-mlkem-1024", Level: model.LevelOK, Algorithm: "ML-KEM-1024", Location: model.Location{Path: "a.go", Line: 1}},
		{RuleID: "cert-key-rsa", Level: model.LevelCritical, WaitingOn: "certificate authorities", Algorithm: "RSA", Location: model.Location{Endpoint: "tls://x:443"}},
	}}
	var buf bytes.Buffer
	if err := Write(&buf, res, set); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Runs[0]
	if len(r.Results) != 2 {
		t.Fatalf("ok finding not left out: %+v", r.Results)
	}
	for _, d := range r.Tool.Driver.Rules {
		if d.Properties["security-severity"] != "2.0" {
			t.Errorf("%s severity %v, want 2.0", d.ID, d.Properties["security-severity"])
		}
	}
	for _, x := range r.Results {
		if x.Level != "note" {
			t.Errorf("%s level %s, want note", x.RuleID, x.Level)
		}
	}
}
