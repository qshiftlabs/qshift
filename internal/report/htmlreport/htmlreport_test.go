package htmlreport

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/probe/sshprobe"
	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
)

func sample() *model.ScanResult {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rsa := func(path string, line int) model.Finding {
		return model.Finding{RuleID: "py-rsa", Kind: model.KindSource, Algorithm: "RSA", KeySize: 2048, Level: model.LevelCritical,
			Description: "RSA key generation", Fix: "Use ML-DSA-87", Location: model.Location{Path: path, Line: line}}
	}
	fs := []model.Finding{
		{RuleID: "py-md5", Kind: model.KindSource, Algorithm: "MD5", Level: model.LevelHigh, Description: "MD5 <script>alert(1)</script>", Location: model.Location{Path: "x.py", Line: 1}},
		{RuleID: "py-md5", Kind: model.KindSource, Algorithm: "MD5", Level: model.LevelHigh, Suppressed: true, SuppressReason: "cache key", Location: model.Location{Path: "y.py", Line: 2}},
		{RuleID: "tls-old-version", Kind: model.KindEndpoint, Algorithm: "TLS 1.0", Level: model.LevelHigh, Description: "Server accepts TLS 1.0", Location: model.Location{Endpoint: "tls://h:443"}},
	}
	for i := 1; i <= maxPlaces+3; i++ {
		fs = append(fs, rsa("a.py", i))
	}
	return &model.ScanResult{Tool: "qshift", Version: "test", Root: "/src/app", FilesScanned: 4, RulesLoaded: 56, StartedAt: now, FinishedAt: now,
		Profile: "cnsa2", Grade: "F", NextSteps: []string{"Fix 1 weak setting on live servers to reach D."}, Findings: fs,
		Endpoints: []any{&tlsprobe.Result{Address: "h:443", Versions: []string{"TLS 1.0", "TLS 1.3"}}}}
}

func render(t *testing.T, res *model.ScanResult, o Options) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, res, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestReport(t *testing.T) {
	out := render(t, sample(), Options{Title: "Acme <Corp>", Now: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)})
	for _, want := range []string{
		"Acme &lt;Corp&gt;", "MD5 &lt;script&gt;", ">F<", "Fix 1 weak setting", "CNSA 2.0",
		"and 3 more", "15 places", "cache key", "tls://h:443", "TLS 1.0, TLS 1.3", "1 Jan 2027", "not an audit by a third party",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report misses %q", want)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Error("finding text is not escaped")
	}
	//self-contained: nothing is loaded from elsewhere
	if regexp.MustCompile(`(?i)(src|href)="(https?:)?//|@import|url\(`).MatchString(out) {
		t.Error("report loads something from outside")
	}
	//the code section comes after the servers
	if strings.Index(out, `id="h-servers"`) > strings.Index(out, `id="h-code"`) {
		t.Error("areas out of order")
	}
}

func TestReportEscapesEverything(t *testing.T) {
	const x = `<img src=x onerror=alert(1)>"'`
	res := sample()
	res.Root = "/src/" + x
	res.Excluded = []string{x}
	res.Warnings = []string{"not scanned: " + x}
	res.Findings = append(res.Findings,
		model.Finding{RuleID: "py-" + x, Kind: model.KindSource, Algorithm: "RSA" + x, Level: model.LevelCritical, Description: x, Fix: x, FixDocURL: "javascript:alert(1)",
			Snippet: x, CNSA2: x, Location: model.Location{Path: "dir/" + x + ".py", Line: 1}},
		model.Finding{RuleID: "py-md5", Kind: model.KindSource, Algorithm: "MD5", Level: model.LevelHigh, Suppressed: true, SuppressReason: x, SuppressedBy: x,
			Location: model.Location{Path: x, Line: 2}},
		model.Finding{RuleID: "py-hashlib-md5", Kind: model.KindSource, Algorithm: "MD5", Level: model.LevelInfo, OriginalLevel: model.LevelHigh, LevelSetBy: x,
			Location: model.Location{Path: x, Line: 3}},
		model.Finding{RuleID: "ssh-no-pq-kex", Kind: model.KindEndpoint, Algorithm: x, Level: model.LevelCritical, Description: x, Location: model.Location{Endpoint: "ssh://" + x}})
	res.Endpoints = append(res.Endpoints, &sshprobe.Result{Address: x, Banner: "SSH-2.0-" + x, Kex: []string{x}, HostKeys: []string{x}})
	out := render(t, res, Options{Title: x})
	if strings.Contains(out, "<img") || strings.Contains(out, "onerror=alert(1)>") {
		t.Error("hostile text reached the page unescaped")
	}
	if strings.Contains(out, `href="javascript:`) {
		t.Error("javascript: link kept")
	}
	if !strings.Contains(out, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Error("escaped text missing")
	}
}

func TestReportNIST(t *testing.T) {
	res := sample()
	res.Profile, res.Grade, res.NextSteps = "nist", "A", nil
	out := render(t, res, Options{})
	for _, want := range []string{"NIST (FIPS 203, 204, 205)", "Nothing left to fix", "report: app"} {
		if !strings.Contains(out, want) {
			t.Errorf("report misses %q", want)
		}
	}
}

func TestReportEU(t *testing.T) {
	res := sample()
	res.Profile = "eu"
	out := render(t, res, Options{})
	if !strings.Contains(out, "EU (ECCG ACM 3.0)") || strings.Contains(out, "only ML-KEM-1024") {
		t.Error("eu report shows another profile")
	}
}

func TestReportWaiting(t *testing.T) {
	res := sample()
	res.Findings = append(res.Findings, model.Finding{RuleID: "cert-key-rsa", Kind: model.KindCertificate, Level: model.LevelCritical, Algorithm: "RSA", KeySize: 2048,
		Description: "Server certificate has an RSA-2048 key", Location: model.Location{Endpoint: "tls://h:443"}, WaitingOn: "public certificate authorities and browsers"})
	res.Grade, res.NextSteps = "A+", nil
	out := render(t, res, Options{})
	for _, want := range []string{"Waiting on others", "Everything that can be fixed today is done. 1 quantum-vulnerable item waits", `class="lvl t-waiting"`} {
		if !strings.Contains(out, want) {
			t.Errorf("report misses %q", want)
		}
	}
}

func TestReportSettings(t *testing.T) {
	res := sample()
	res.Excluded = []string{"vendor/**"}
	res.Warnings = []string{"not scanned: big.bin (larger than 4 MiB)"}
	res.Findings = append(res.Findings, model.Finding{RuleID: "py-hashlib-md5", Kind: model.KindSource, Level: model.LevelInfo, OriginalLevel: model.LevelHigh, LevelSetBy: ".qshift.yml",
		Algorithm: "MD5", Location: model.Location{Path: "cache.py", Line: 4}})
	out := render(t, res, Options{})
	for _, want := range []string{"What the settings changed", "<code>vendor/**</code>", "info, set by .qshift.yml (was high)", "larger than 4 MiB"} {
		if !strings.Contains(out, want) {
			t.Errorf("report misses %q", want)
		}
	}
}

func TestReportOrder(t *testing.T) {
	res := &model.ScanResult{FilesScanned: 3, Grade: "C", Profile: "cnsa2", Findings: []model.Finding{
		{RuleID: "go-ecdsa", Kind: model.KindSource, Algorithm: "ECDSA", Level: model.LevelCritical, Primitive: "signature", Location: model.Location{Path: "s.go", Line: 1}},
		{RuleID: "go-ecdsa", Kind: model.KindSource, Algorithm: "ECDSA", Level: model.LevelCritical, Primitive: "signature", Location: model.Location{Path: "s.go", Line: 2}},
		{RuleID: "go-rsa", Kind: model.KindSource, Algorithm: "RSA", Level: model.LevelCritical, Primitive: "signature-or-kem", Location: model.Location{Path: "r.go", Line: 1}},
		{RuleID: "go-ecdh", Kind: model.KindSource, Algorithm: "ECDH", Level: model.LevelCritical, Primitive: "key-agreement", Location: model.Location{Path: "k.go", Line: 1}},
	}}
	out := render(t, res, Options{Now: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)})
	if !strings.Contains(out, "<strong>Order for the quantum-vulnerable ones:</strong> 1 protects data in transit") {
		t.Error("order line missing")
	}
	k, r, s := strings.Index(out, "go-ecdh"), strings.Index(out, "go-rsa"), strings.Index(out, "go-ecdsa")
	if !(k < r && r < s) {
		t.Errorf("order in the report %d %d %d", k, r, s)
	}
	if strings.Contains(render(t, sample(), Options{}), "Order for the quantum-vulnerable ones") != hasCritical(sample()) {
		t.Error("order line shown without quantum-vulnerable findings or missing with them")
	}
}

func hasCritical(r *model.ScanResult) bool {
	for _, f := range r.Active() {
		if f.Level == model.LevelCritical && !f.Waits() {
			return true
		}
	}
	return false
}
