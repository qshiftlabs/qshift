// Package cbom writes a CycloneDX 1.6 or 1.7 Cryptography Bill of Materials (CBOM).
//
// Every distinct algorithm, protocol and certificate is one cryptographic-asset component;
// where it was found (file and line, or server address) goes into evidence.occurrences.
// Crypto libraries from dependency manifests are library components with a package URL.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/probe/sshprobe"
	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
)

// Versions are the CycloneDX spec versions this writer emits.
var Versions = []string{"1.6", "1.7"}

const infoURI = "https://qshiftlabs.com"

type bom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`
	// Dependencies names the algorithms a hybrid combines
	Dependencies []dependency `json:"dependencies,omitempty"`
	// Compositions says the list of crypto assets is incomplete when code went unread
	Compositions []composition `json:"compositions,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type composition struct {
	Aggregate string `json:"aggregate"`
}

type metadata struct {
	Timestamp string `json:"timestamp"`
	// Lifecycles says what the document describes: code before a build, a built image or a running server
	Lifecycles []lifecycle `json:"lifecycles,omitempty"`
	Tools      tools       `json:"tools"`
	Component  *component  `json:"component,omitempty"`
}

type lifecycle struct {
	Phase string `json:"phase"`
}

// Subject is what the CBOM is about, as its producer names it; a scanner cannot know it.
type Subject struct {
	Name, Version string
	// Type is product, deployment, service or system
	Type string
	// ID is a package URL (pkg:...) for a product, a tag URI (tag:...) for the others
	ID string
	// Image says the scan read a built container image, not source code
	Image bool
}

// SubjectTypes are the values of Subject.Type, the subject types of the PKI Consortium CBOM profiles
var SubjectTypes = []string{"product", "deployment", "service", "system"}

// Check says what is wrong with a subject, nil when it is empty or complete
func (s Subject) Check() error {
	if s.ID != "" && s.Type == "" {
		return fmt.Errorf("a CBOM subject id needs a subject type (%s)", strings.Join(SubjectTypes, ", "))
	}
	if s.Type == "" {
		return nil
	}
	if !containsStr(SubjectTypes, s.Type) {
		return fmt.Errorf("unknown CBOM subject type %q (want one of %s)", s.Type, strings.Join(SubjectTypes, ", "))
	}
	want := "tag:"
	if s.Type == "product" {
		want = "pkg:"
	}
	if s.ID != "" && !strings.HasPrefix(s.ID, want) {
		return fmt.Errorf("the id of a %s starts with %s, not %q", s.Type, want, s.ID)
	}
	return nil
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type       string      `json:"type"`
	BOMRef     string      `json:"bom-ref,omitempty"`
	Group      string      `json:"group,omitempty"`
	Name       string      `json:"name"`
	Version    string      `json:"version,omitempty"`
	PURL       string      `json:"purl,omitempty"`
	Crypto     *cryptoProp `json:"cryptoProperties,omitempty"`
	Evidence   *evidence   `json:"evidence,omitempty"`
	Properties []property  `json:"properties,omitempty"`
	ExtRefs    []extRef    `json:"externalReferences,omitempty"`
}

type extRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cryptoProp struct {
	AssetType string     `json:"assetType"`
	Algorithm *algProp   `json:"algorithmProperties,omitempty"`
	Cert      *certProp  `json:"certificateProperties,omitempty"`
	Protocol  *protoProp `json:"protocolProperties,omitempty"`
}

type algProp struct {
	Primitive    string `json:"primitive"`
	ParameterSet string `json:"parameterSetIdentifier,omitempty"`
	Curve        string `json:"curve,omitempty"`
	// Family and EllipticCurve are CycloneDX 1.7 fields; 1.7 deprecates curve for ellipticCurve
	Family        string `json:"algorithmFamily,omitempty"`
	EllipticCurve string `json:"ellipticCurve,omitempty"`
	NISTLevel     *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type certProp struct {
	SubjectName  string `json:"subjectName"`
	IssuerName   string `json:"issuerName"`
	NotBefore    string `json:"notValidBefore"`
	NotAfter     string `json:"notValidAfter"`
	SignatureRef string `json:"signatureAlgorithmRef,omitempty"`
	PublicKeyRef string `json:"subjectPublicKeyRef,omitempty"`
	Format       string `json:"certificateFormat"`
}

type protoProp struct {
	Type         string        `json:"type"`
	Version      string        `json:"version,omitempty"`
	CipherSuites []cipherSuite `json:"cipherSuites,omitempty"`
	CryptoRef    []string      `json:"cryptoRefArray,omitempty"`
}

type cipherSuite struct {
	Name string `json:"name"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Context  string `json:"additionalContext,omitempty"`
}

// builder collects components by bom-ref so each asset appears once.
type builder struct {
	order []string
	comps map[string]*component
	level map[string]model.Level
	rules map[string]map[string]bool
	seen  map[string]bool // ref + location, so one place is listed once per asset
	//byName finds a component by its display name
	byName map[string]string
}

func newBuilder() *builder {
	return &builder{comps: map[string]*component{}, level: map[string]model.Level{}, rules: map[string]map[string]bool{}, seen: map[string]bool{}, byName: map[string]string{}}
}

func (b *builder) add(c component) *component {
	if have, ok := b.comps[c.BOMRef]; ok {
		return have
	}
	cc := c
	b.comps[c.BOMRef] = &cc
	b.byName[c.Name] = c.BOMRef
	b.order = append(b.order, c.BOMRef)
	return &cc
}

func (b *builder) occur(ref string, o occurrence) {
	key := ref + "\x00" + o.Location + "\x00" + strconv.Itoa(o.Line)
	if b.seen[key] {
		return
	}
	b.seen[key] = true
	c := b.comps[ref]
	if c.Evidence == nil {
		c.Evidence = &evidence{}
	}
	c.Evidence.Occurrences = append(c.Evidence.Occurrences, o)
}

func (b *builder) grade(ref string, lvl model.Level, ruleID string) {
	if lvl.Rank() > b.level[ref].Rank() || b.level[ref] == "" {
		b.level[ref] = lvl
	}
	if ruleID == "" {
		return
	}
	if b.rules[ref] == nil {
		b.rules[ref] = map[string]bool{}
	}
	b.rules[ref][ruleID] = true
}

var refUnsafe = regexp.MustCompile(`[^a-z0-9.\-]+`)

func slug(s string) string {
	return strings.Trim(refUnsafe.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// algorithm adds (or finds) an algorithm component and returns its bom-ref
func (b *builder) algorithm(name, primitive string, bits int) string {
	display := name
	if bits > 0 && !strings.Contains(name, strconv.Itoa(bits)) {
		display = fmt.Sprintf("%s-%d", name, bits)
	}
	ref := "crypto/algorithm/" + slug(display)
	ap := &algProp{Primitive: cdxPrimitive(primitive, display), NISTLevel: nistLevel(display)}
	//a hybrid key exchange (X25519MLKEM768) combines two: CycloneDX names that a combiner, family ML-KEM in 1.7
	if hybridName.MatchString(strings.ToLower(display)) && (ap.Primitive == "kem" || ap.Primitive == "key-agree" || ap.Primitive == "other") {
		ap.Primitive = "combiner"
	}
	if bits > 0 {
		ap.ParameterSet = strconv.Itoa(bits)
	}
	if c := curveOf(display); c != "" {
		ap.Curve = c
	}
	b.add(component{Type: "cryptographic-asset", BOMRef: ref, Name: display, Crypto: &cryptoProp{AssetType: "algorithm", Algorithm: ap}})
	return ref
}

// phases are the CycloneDX lifecycle phases of a result: pre-build for source code, post-build for a container image,
// discovery for servers that were asked
func phases(res *model.ScanResult, image bool) []lifecycle {
	var out []lifecycle
	switch {
	case image:
		out = append(out, lifecycle{"post-build"})
	case res.FilesScanned > 0:
		out = append(out, lifecycle{"pre-build"})
	}
	if len(res.Endpoints) > 0 {
		out = append(out, lifecycle{"discovery"})
	}
	return out
}

// Write emits the CBOM. version is "1.6" or "1.7".
func Write(w io.Writer, res *model.ScanResult, version string, about Subject) error {
	if err := about.Check(); err != nil {
		return err
	}
	if version == "" {
		version = "1.6"
	}
	if version != "1.6" && version != "1.7" {
		return fmt.Errorf("unknown CycloneDX version %q (want 1.6 or 1.7)", version)
	}
	b := newBuilder()
	//endpoints first, so server findings can grade the components they name
	for _, e := range res.Endpoints {
		switch r := e.(type) {
		case *tlsprobe.Result:
			b.tls(r)
		case *sshprobe.Result:
			b.ssh(r)
		}
	}
	for _, f := range res.Findings {
		b.finding(f)
	}
	for _, f := range res.Inventory {
		b.listed(f)
	}
	//last, so a part never takes the place of a component a finding grades by name
	deps := b.hybridParts()

	out := bom{
		BOMFormat:    "CycloneDX",
		SpecVersion:  version,
		SerialNumber: "urn:uuid:" + uuid4(),
		Version:      1,
		Metadata: metadata{
			Timestamp:  stamp(res.FinishedAt),
			Lifecycles: phases(res, about.Image),
			Tools: tools{Components: []component{{Type: "application", Name: res.Tool, Version: res.Version,
				ExtRefs: []extRef{{Type: "website", URL: infoURI}}}}},
		},
		Components:   []component{},
		Dependencies: deps,
	}
	if res.Root != "" && res.FilesScanned > 0 {
		out.Metadata.Component = &component{Type: "application", Name: filepath.Base(res.Root)}
	}
	if about.Name+about.Version+about.Type != "" {
		c := out.Metadata.Component
		if c == nil {
			c = &component{Type: "application", Name: res.Tool + " scan"}
			out.Metadata.Component = c
		}
		if about.Name != "" {
			c.Name = about.Name
		}
		c.Version = about.Version
		if about.Type != "" {
			c.Properties = append(c.Properties, property{"pkic:profile:subjectType", about.Type})
		}
		switch {
		case strings.HasPrefix(about.ID, "pkg:"):
			c.PURL = about.ID
		case about.ID != "":
			c.BOMRef = about.ID
			c.Properties = append(c.Properties, property{"pkic:profile:subjectIdentifier", about.ID})
		}
	}
	//a scanner cannot claim a complete list, so only the known gap is stated
	if res.Coverage != nil && res.Coverage.Partial {
		out.Compositions = []composition{{Aggregate: "incomplete"}}
		if out.Metadata.Component != nil {
			for _, l := range res.Coverage.Lines()[1:] {
				out.Metadata.Component.Properties = append(out.Metadata.Component.Properties, property{"qshift:coverage", l})
			}
		}
	}
	for _, ref := range b.order {
		c := *b.comps[ref]
		if version != "1.6" && c.Crypto != nil && c.Crypto.Algorithm != nil {
			cp, ap := *c.Crypto, *c.Crypto.Algorithm
			ap.Family, ap.EllipticCurve, ap.Curve = familyOf(c.Name, ap.Primitive), ellipticCurveOf(c.Name), ""
			cp.Algorithm = &ap
			c.Crypto = &cp
		}
		if lvl := b.level[ref]; lvl != "" {
			c.Properties = append(c.Properties, property{"qshift:level", string(lvl)})
		}
		if len(b.rules[ref]) > 0 {
			var ids []string
			for id := range b.rules[ref] {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			c.Properties = append(c.Properties, property{"qshift:rules", strings.Join(ids, ",")})
		}
		out.Components = append(out.Components, c)
	}
	sort.SliceStable(out.Components, func(i, j int) bool {
		a, c := assetKind(out.Components[i]), assetKind(out.Components[j])
		if a != c {
			return assetOrder[a] < assetOrder[c]
		}
		return out.Components[i].Name < out.Components[j].Name
	})
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

var assetOrder = map[string]int{"protocol": 0, "certificate": 1, "algorithm": 2, "library": 3}

func assetKind(c component) string {
	if c.Crypto == nil {
		return c.Type
	}
	return c.Crypto.AssetType
}

// Findings about storage or dates, not about an algorithm in use.
var notAlgorithm = map[string]bool{
	"key-private-in-repo": true, "key-encrypted-in-repo": true, "keystore-in-repo": true,
	"cert-expired": true, "cert-expires-soon": true, "cert-lifetime-shrinks": true, "cert-lifetime-over-limit": true,
}

func (b *builder) finding(f model.Finding) {
	//a note on a library or toolchain default is not crypto in the code (go-tls-hybrid-default)
	if f.Level == model.LevelInfo && f.Via != "" {
		return
	}
	//servers are described from res.Endpoints, which has the full lists: their findings only grade what they name
	if f.Kind == model.KindEndpoint {
		for _, name := range strings.Split(f.Algorithm, ", ") {
			if ref, ok := b.byName[name]; ok {
				b.grade(ref, f.Level, f.RuleID)
			}
		}
		return
	}
	if f.Kind == model.KindDependency {
		if f.Package != nil {
			ref := b.library(f.Package)
			b.occur(ref, occurrence{Location: f.Location.Path, Line: f.Location.Line, Context: f.Description})
			b.grade(ref, f.Level, f.RuleID)
		}
		return
	}
	if notAlgorithm[f.RuleID] || f.Algorithm == "" || f.Algorithm == "unknown" {
		return
	}
	occ := occurrence{Location: f.Location.Path, Line: f.Location.Line, Context: f.Description}
	if f.Location.Endpoint != "" {
		occ = occurrence{Location: f.Location.Endpoint, Context: f.Description}
	}
	if f.Cert != nil {
		ref, key, sig := b.certificateAt(f.Cert, occ.Location, occ.Line)
		b.grade(ref, f.Level, f.RuleID)
		if strings.HasPrefix(f.RuleID, "cert-key-") {
			b.grade(key, f.Level, f.RuleID)
		}
		if strings.HasPrefix(f.RuleID, "cert-sig-weak-hash") {
			b.grade(sig, f.Level, f.RuleID)
		}
		return
	}
	if kexRules[f.RuleID] {
		b.kex(f, occ)
	}
	if f.Primitive == "protocol" {
		for _, name := range strings.Split(f.Algorithm, ", ") {
			ref := b.protocol(name, protoType(name), protoVersion(name))
			b.occur(ref, occ)
			b.grade(ref, f.Level, f.RuleID)
		}
		return
	}
	ref := b.algorithm(f.Algorithm, f.Primitive, f.KeySize)
	b.occur(ref, occ)
	b.grade(ref, f.Level, f.RuleID)
	if suiteRules[f.RuleID] {
		b.suites(f, occ, suiteNames(f.Snippet))
	}
}

// listed adds what an inventory rule found (model.ScanResult.Inventory): no level, since it is not a finding
func (b *builder) listed(f model.Finding) {
	f.Level = ""
	if f.Algorithm != suitesName {
		b.finding(f)
		return
	}
	//TLS 1.3 suites have no key exchange in the name, so only the inventory lists them
	b.suites(f, occurrence{Location: f.Location.Path, Line: f.Location.Line, Context: f.Description},
		append(suiteNames(f.Snippet), tls13Suite.FindAllString(f.Snippet, -1)...))
}

// Items turns the inventory into what the JSON result lists: no code lines, only the suite names of a suite list
func Items(inv []model.Finding) []model.InventoryItem {
	out := make([]model.InventoryItem, 0, len(inv))
	for _, f := range inv {
		it := model.InventoryItem{RuleID: f.RuleID, Algorithm: f.Algorithm, Primitive: f.Primitive, KeySize: f.KeySize, Location: f.Location}
		if f.Algorithm == suitesName {
			it.Suites = append(suiteNames(f.Snippet), tls13Suite.FindAllString(f.Snippet, -1)...)
		}
		out = append(out, it)
	}
	return out
}

// suitesName is the name of the TLS protocol component of a cipher suite list, and the algorithm of the
// inventory rules that read one
const suitesName = "TLS cipher suites"

// rules whose line is a TLS cipher suite list: the suites named there also go into a TLS protocol component
var suiteRules = map[string]bool{"conf-tls-weak-cipher": true, "go-tls-weak-suite": true, "c-openssl-weak-cipher-list": true}

var (
	tls13Suite   = regexp.MustCompile(`\bTLS_(AES_128_GCM_SHA256|AES_256_GCM_SHA384|CHACHA20_POLY1305_SHA256|AES_128_CCM_SHA256|AES_128_CCM_8_SHA256)\b`)
	ianaSuite    = regexp.MustCompile(`\bTLS_[A-Z0-9]+(_[A-Z0-9]+)*_WITH_[A-Z0-9_]+\b`)
	opensslSuite = regexp.MustCompile(`^[A-Z0-9]+(-[A-Z0-9]+)+$`)
	//an OpenSSL suite name names a cipher, MAC or key exchange; other dashed words on the line are not suites
	suiteWord  = regexp.MustCompile(`AES|CHACHA20|CAMELLIA|ARIA|SEED|IDEA|SM4|DES|RC4|NULL|GCM|CCM|SHA|MD5|DHE|RSA|PSK|ECDSA|DSS|SRP|KRB5`)
	suiteSplit = regexp.MustCompile(`[\s:,"';]+`)
)

// suiteNames lists the cipher suites a line enables: IANA names (Go) or OpenSSL names, skipping
// keywords (HIGH, aNULL) and suites switched off with ! or -
func suiteNames(line string) []string {
	//a long line is cut with "...": its last name may be cut too
	if cut, ok := strings.CutSuffix(line, "..."); ok {
		if i := strings.LastIndexAny(cut, " :,\"'"); i >= 0 {
			line = cut[:i]
		} else {
			return nil
		}
	}
	if m := ianaSuite.FindAllString(line, -1); len(m) > 0 {
		return m
	}
	var out []string
	for _, tok := range suiteSplit.Split(line, -1) {
		tok = strings.TrimPrefix(tok, "+")
		if opensslSuite.MatchString(tok) && suiteWord.MatchString(tok) && !containsStr(out, tok) {
			out = append(out, tok)
		}
	}
	return out
}

// rules whose line lists key exchange methods or groups: the classic ones named there get their own component
var kexRules = map[string]bool{
	"conf-ssh-kex-no-pq": true, "conf-ssh-kex-mlkem768": true, "conf-ssh-kex-sntrup": true, "conf-ssh-weak-kex": true,
	"conf-ipsec-weak": true, "conf-ipsec-ike-no-pq": true,
	"conf-groups-no-pq": true, "conf-groups-pq-below-cnsa2": true, "conf-groups-pq-cnsa2": true, "conf-java-named-groups-no-pq": true,
	"k8s-groups-no-pq": true, "k8s-groups-pq-below-cnsa2": true, "k8s-groups-pq-cnsa2": true,
	"go-tls-curves-no-pq": true, "go-tls-curves-pq-below-cnsa2": true, "go-tls-curves-pq-cnsa2": true,
}

type kexAlg struct {
	name  string
	bits  int
	level model.Level
}

// post-quantum hybrids a group or KexAlgorithms line can name, with the level their own rules give them
var pqKex = map[string]kexAlg{
	"x25519mlkem768":                     {name: "X25519MLKEM768", level: model.LevelMedium},
	"secp256r1mlkem768":                  {name: "SecP256r1MLKEM768", level: model.LevelMedium},
	"secp384r1mlkem1024":                 {name: "SecP384r1MLKEM1024", level: model.LevelOK},
	"mlkem512":                           {name: "MLKEM512", level: model.LevelMedium},
	"mlkem768":                           {name: "MLKEM768", level: model.LevelMedium},
	"mlkem1024":                          {name: "MLKEM1024", level: model.LevelOK},
	"mlkem768x25519-sha256":              {name: "mlkem768x25519", level: model.LevelMedium},
	"mlkem768nistp256-sha256":            {name: "mlkem768nistp256", level: model.LevelMedium},
	"mlkem1024nistp384-sha384":           {name: "mlkem1024nistp384", level: model.LevelOK},
	"sntrup761x25519-sha512":             {name: "sntrup761x25519", level: model.LevelMedium},
	"sntrup761x25519-sha512@openssh.com": {name: "sntrup761x25519", level: model.LevelMedium},
}

var (
	kexSplit   = regexp.MustCompile(`[\s:,;=+"'!^\[\]{}()]+`)
	modpRe     = regexp.MustCompile(`^modp(\d{3,5})$`)
	ffdheRe    = regexp.MustCompile(`^ffdhe(\d{4})$`)
	ecpRe      = regexp.MustCompile(`^ecp(256|384|521)$`)
	sshGroupRe = regexp.MustCompile(`^diffie-hellman-group(1|14|15|16|17|18|-exchange)-`)
	nistpRe    = regexp.MustCompile(`^ecdh-sha2-nistp(256|384|521)$`)
	//bits of the SSH Diffie-Hellman groups (RFC 4253, RFC 8268); group exchange picks its own
	sshGroupBits = map[string]int{"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}
	namedCurves  = map[string]string{"prime256v1": "P-256", "secp256r1": "P-256", "p-256": "P-256", "secp384r1": "P-384", "p-384": "P-384", "secp521r1": "P-521", "p-521": "P-521",
		"curvep256": "P-256", "curvep384": "P-384", "curvep521": "P-521"}
)

// kexNames lists the key exchanges a config line enables: SSH methods, TLS groups (hybrids too, a
// line can mix sizes) and IKE proposal parts
func kexNames(line string) []kexAlg {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	var out []kexAlg
	add := func(a kexAlg) {
		for _, x := range out {
			if x == a {
				return
			}
		}
		out = append(out, a)
	}
	for _, tok := range kexSplit.Split(strings.ToLower(line), -1) {
		//Go constants: tls.X25519MLKEM768, tls.CurveP256
		tok = strings.TrimPrefix(tok, "tls.")
		if a, ok := kexToken(tok); ok {
			add(a)
			continue
		}
		//IKE proposals: aes256-sha256-modp2048
		for _, part := range strings.Split(tok, "-") {
			if a, ok := kexPart(part); ok {
				add(a)
			}
		}
	}
	return out
}

func kexToken(t string) (kexAlg, bool) {
	if a, ok := pqKex[t]; ok {
		return a, true
	}
	switch t {
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		return kexAlg{name: "X25519"}, true
	case "curve448-sha512":
		return kexAlg{name: "X448"}, true
	}
	if c, ok := namedCurves[t]; ok {
		return kexAlg{name: "ECDH " + c}, true
	}
	if m := nistpRe.FindStringSubmatch(t); m != nil {
		return kexAlg{name: "ECDH P-" + m[1]}, true
	}
	if m := sshGroupRe.FindStringSubmatch(t); m != nil {
		return kexAlg{name: "DH", bits: sshGroupBits[m[1]]}, true
	}
	return kexPart(t)
}

func kexPart(p string) (kexAlg, bool) {
	switch p {
	case "x25519", "curve25519":
		return kexAlg{name: "X25519"}, true
	case "x448", "curve448":
		return kexAlg{name: "X448"}, true
	}
	if m := modpRe.FindStringSubmatch(p); m != nil {
		bits, _ := strconv.Atoi(m[1])
		return kexAlg{name: "DH", bits: bits}, true
	}
	if m := ffdheRe.FindStringSubmatch(p); m != nil {
		bits, _ := strconv.Atoi(m[1])
		return kexAlg{name: "DH", bits: bits}, true
	}
	if m := ecpRe.FindStringSubmatch(p); m != nil {
		return kexAlg{name: "ECDH P-" + m[1]}, true
	}
	return kexAlg{}, false
}

// kex adds one algorithm component per classic key exchange the line names
func (b *builder) kex(f model.Finding, occ occurrence) {
	for _, a := range kexNames(f.Snippet) {
		ref := b.algorithm(a.name, "key-agreement", a.bits)
		b.occur(ref, occ)
		lvl := f.Level
		if a.level != "" {
			lvl = a.level
		}
		b.grade(ref, lvl, f.RuleID)
	}
}

// suites adds one TLS protocol component per place, listing the suites that line enables
func (b *builder) suites(f model.Finding, occ occurrence, names []string) {
	if len(names) == 0 {
		return
	}
	ref := "crypto/protocol/tls-cipher-suites/" + slug(occ.Location+"-"+strconv.Itoa(occ.Line))
	b.add(component{Type: "cryptographic-asset", BOMRef: ref, Name: suitesName, Crypto: &cryptoProp{AssetType: "protocol", Protocol: &protoProp{Type: "tls"}}})
	p := b.comps[ref].Crypto.Protocol
	for _, n := range names {
		if !containsSuite(p.CipherSuites, n) {
			p.CipherSuites = append(p.CipherSuites, cipherSuite{Name: n})
		}
	}
	b.occur(ref, occ)
	b.grade(ref, f.Level, f.RuleID)
}

func containsSuite(xs []cipherSuite, n string) bool {
	for _, x := range xs {
		if x.Name == n {
			return true
		}
	}
	return false
}

// library adds (or finds) a library component; a range instead of an exact version goes into a property
func (b *builder) library(p *model.PackageInfo) string {
	ref := "library/" + p.Ecosystem + "/" + p.Name + "@" + p.Version
	c := component{Type: "library", BOMRef: ref, Name: p.Name, PURL: p.PURL,
		Properties: []property{{"qshift:ecosystem", p.Ecosystem}}}
	if p.Ecosystem == "maven" {
		if g, a, ok := strings.Cut(p.Name, ":"); ok {
			c.Group, c.Name = g, a
		}
	}
	switch {
	case p.Exact:
		c.Version = p.Version
	case p.Version != "":
		c.Properties = append(c.Properties, property{"qshift:version-range", p.Version})
	}
	if p.Via != "" {
		c.Properties = append(c.Properties, property{"qshift:comes-in-with", p.Via})
	}
	b.add(c)
	return ref
}

// sigName gives a Go certificate signature name (SHA1-RSA, ECDSA-SHA384) the JCA form other tools
// read (SHA1withRSA, SHA384withECDSA), so the hash shows; other names stay as they are
func sigName(goName string) string {
	if h, alg, ok := strings.Cut(goName, "-"); ok {
		switch {
		case alg == "RSA" || alg == "RSAPSS":
			if alg == "RSAPSS" {
				return h + "withRSA/PSS"
			}
			return h + "withRSA"
		case h == "ECDSA" || h == "DSA":
			return strings.ReplaceAll(alg, "-", "") + "with" + h
		}
	}
	return goName
}

// certificateAt adds a certificate with its key and signature algorithms, each with the place it was seen at
func (b *builder) certificateAt(in *model.CertInfo, loc string, line int) (ref, key, sig string) {
	ref = b.certificate(in)
	b.occur(ref, occurrence{Location: loc, Line: line})
	key = b.algorithm(in.KeyAlg, "signature", keyBits(in))
	b.occur(key, occurrence{Location: loc, Line: line, Context: "certificate public key"})
	sig = b.algorithm(sigName(in.SigAlg), "signature", 0)
	b.occur(sig, occurrence{Location: loc, Line: line, Context: "certificate signature"})
	return ref, key, sig
}

func (b *builder) certificate(in *model.CertInfo) string {
	ref := "crypto/certificate/" + in.Fingerprint[:min(16, len(in.Fingerprint))]
	sig := b.algorithm(sigName(in.SigAlg), "signature", 0)
	key := b.algorithm(in.KeyAlg, "signature", keyBits(in))
	b.add(component{Type: "cryptographic-asset", BOMRef: ref, Name: in.Subject, Crypto: &cryptoProp{
		AssetType: "certificate",
		Cert: &certProp{SubjectName: in.Subject, IssuerName: in.Issuer, NotBefore: stamp(in.NotBefore), NotAfter: stamp(in.NotAfter),
			SignatureRef: sig, PublicKeyRef: key, Format: "X.509"},
	}})
	return ref
}

func keyBits(in *model.CertInfo) int {
	if in.KeyAlg == "RSA" {
		return in.KeyBits
	}
	return 0
}

func (b *builder) protocol(name, typ, version string) string {
	ref := "crypto/protocol/" + slug(name)
	pp := &protoProp{Type: typ, Version: version}
	b.add(component{Type: "cryptographic-asset", BOMRef: ref, Name: name, Crypto: &cryptoProp{AssetType: "protocol", Protocol: pp}})
	return ref
}

func (b *builder) tls(r *tlsprobe.Result) {
	loc := "tls://" + r.Address
	var groupRefs []string
	for _, g := range r.Groups {
		prim := "key-agree"
		if g.Kind != tlsprobe.KindClassic {
			prim = "kem"
		}
		ref := b.algorithm(g.Name, prim, 0)
		b.occur(ref, occurrence{Location: loc, Context: "TLS 1.3 key exchange group"})
		groupRefs = append(groupRefs, ref)
	}
	for _, v := range r.Versions {
		ref := b.protocol(v, "tls", protoVersion(v))
		b.occur(ref, occurrence{Location: loc})
		var refs, suites []string
		if v == "TLS 1.3" {
			refs = append(refs, groupRefs...)
			if r.AES256 != nil && *r.AES256 {
				suites = append(suites, "TLS_AES_256_GCM_SHA384")
			}
		}
		//only the version of that handshake: what an older one picks was not asked
		if v == r.ChainVersion {
			if r.ChainCipher != "" && !containsStr(suites, r.ChainCipher) {
				suites = append(suites, r.ChainCipher)
			}
			if len(r.Chain) > 0 {
				cert, _, _ := b.certificateAt(&r.Chain[0], r.Endpoint(), 0)
				refs = append(refs, cert)
			}
		}
		p := b.comps[ref].Crypto.Protocol
		for _, s := range suites {
			if !containsSuite(p.CipherSuites, s) {
				p.CipherSuites = append(p.CipherSuites, cipherSuite{Name: s})
			}
			if name, prim := suiteCipher(s); name != "" {
				c := b.algorithm(name, prim, 0)
				b.occur(c, occurrence{Location: loc, Context: v + " cipher"})
				refs = append(refs, c)
			}
		}
		for _, x := range refs {
			if !containsStr(p.CryptoRef, x) {
				p.CryptoRef = append(p.CryptoRef, x)
			}
		}
	}
}

// suiteCipher is the cipher in an IANA cipher suite name, with its CycloneDX primitive; empty when it is none of these
func suiteCipher(suite string) (name, primitive string) {
	for _, c := range []struct{ in, name, primitive string }{
		{"_AES_256_GCM_", "AES-256-GCM", "ae"}, {"_AES_128_GCM_", "AES-128-GCM", "ae"}, {"_CHACHA20_POLY1305", "ChaCha20-Poly1305", "ae"},
		{"_AES_256_CBC_", "AES-256-CBC", "block-cipher"}, {"_AES_128_CBC_", "AES-128-CBC", "block-cipher"},
		{"_3DES_EDE_CBC_", "3DES", "block-cipher"}, {"_RC4_128_", "RC4", "stream-cipher"},
	} {
		if strings.Contains(suite, c.in) {
			return c.name, c.primitive
		}
	}
	return "", ""
}

func (b *builder) ssh(r *sshprobe.Result) {
	loc := "ssh://" + r.Address
	var refs []string
	lists := []struct {
		names     []string
		primitive string
		context   string
	}{
		{r.Kex, "key-agree", "SSH key exchange"},
		{r.HostKeys, "signature", "SSH host key"},
		{r.Ciphers, "ae", "SSH cipher"},
		{r.MACs, "mac", "SSH MAC"},
	}
	for _, l := range lists {
		for _, n := range l.names {
			if strings.HasPrefix(n, "ext-info-") || strings.HasPrefix(n, "kex-strict-") {
				continue
			}
			prim := l.primitive
			if prim == "key-agree" && (strings.HasPrefix(n, "mlkem") || strings.HasPrefix(n, "sntrup")) {
				prim = "kem"
			}
			if prim == "ae" && !strings.Contains(n, "gcm") && !strings.Contains(n, "poly1305") {
				prim = "block-cipher"
			}
			ref := b.algorithm(n, prim, 0)
			b.occur(ref, occurrence{Location: loc, Context: l.context})
			refs = append(refs, ref)
		}
	}
	ref := b.protocol("SSH 2.0", "ssh", "2.0")
	b.occur(ref, occurrence{Location: loc, Context: r.Banner})
	p := b.comps[ref].Crypto.Protocol
	for _, x := range refs {
		if !containsStr(p.CryptoRef, x) {
			p.CryptoRef = append(p.CryptoRef, x)
		}
	}
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func protoType(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "tls"), strings.Contains(l, "ssl"):
		return "tls"
	case strings.Contains(l, "ssh"):
		return "ssh"
	}
	return "other"
}

var protoVersionRe = regexp.MustCompile(`^(?:TLS |SSLv|SSH )(\d(?:\.\d)?)(?: only)?$`)

// protoVersion is the version in a protocol name, empty when it names none or several ("TLS 1.0/1.1")
func protoVersion(name string) string {
	if m := protoVersionRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// cdxPrimitive maps a qshift primitive to the CycloneDX enum (the 1.6 list, which 1.7 keeps)
func cdxPrimitive(p, name string) string {
	switch p {
	case "signature", "hash", "kem", "mac", "ae", "block-cipher", "stream-cipher", "kdf", "drbg", "pke":
		return p
	case "key-agreement", "key-agree":
		return "key-agree"
	case "cipher":
		l := strings.ToLower(name)
		if l == "rc4" || strings.Contains(l, "arcfour") || strings.Contains(l, "chacha") {
			return "stream-cipher"
		}
		if strings.Contains(l, "/") {
			return "other"
		}
		return "block-cipher"
	}
	return "other"
}

// NIST PQC security categories (FIPS 203/204/205); classic public key and broken hashes are 0.
var pqLevels = []struct {
	match string
	level int
}{
	{"mlkem1024", 5}, {"ml-kem-1024", 5}, {"secp384r1mlkem1024", 5}, {"mlkem1024nistp384", 5},
	{"ml-dsa-87", 5}, {"mldsa87", 5},
	{"ml-dsa-65", 3}, {"mldsa65", 3}, {"ml-kem-768", 3}, {"mlkem768", 3},
	{"ml-dsa-44", 2}, {"mldsa44", 2},
	{"ml-kem-512", 1}, {"mlkem512", 1},
}

var classicPublic = []string{"rsa", "ecdsa", "ecdh", "ed25519", "ed448", "x25519", "x448", "curve25519", "secp", "ffdhe", "diffie-hellman", "dsa", "dh", "eddsa", "xdh", "nistp", "md5", "sha1", "sha-1"}

func nistLevel(name string) *int {
	l := strings.ToLower(strings.ReplaceAll(name, " ", ""))
	for _, p := range pqLevels {
		if strings.Contains(l, p.match) {
			v := p.level
			return &v
		}
	}
	//a name mixing post-quantum and classic parts ("ML-KEM-1024 or ML-DSA-87") is matched above; anything else classic is 0
	if strings.Contains(l, "ml-") || strings.Contains(l, "mlkem") || strings.Contains(l, "mldsa") || strings.Contains(l, "slh") || strings.Contains(l, "sntrup") {
		return nil
	}
	for _, c := range classicPublic {
		if strings.Contains(l, c) {
			zero := 0
			return &zero
		}
	}
	return nil
}

func curveOf(name string) string {
	l := strings.ToLower(name)
	for _, c := range []struct{ match, curve string }{
		{"p-256", "secp256r1"}, {"p-384", "secp384r1"}, {"p-521", "secp521r1"},
		{"nistp256", "secp256r1"}, {"nistp384", "secp384r1"}, {"nistp521", "secp521r1"},
		{"secp256k1", "secp256k1"},
	} {
		if strings.Contains(l, c.match) {
			return c.curve
		}
	}
	return ""
}

// CycloneDX 1.7 algorithm families by name, first match wins; hybrids (X25519MLKEM768) get none
var families = []struct {
	re     *regexp.Regexp
	family string
}{
	{regexp.MustCompile(`ml-?kem|kyber`), "ML-KEM"},
	{regexp.MustCompile(`slh-?dsa|sphincs`), "SLH-DSA"},
	{regexp.MustCompile(`ml-?dsa|dilithium`), "ML-DSA"},
	{regexp.MustCompile(`xmss`), "XMSS"},
	{regexp.MustCompile(`\b(lms|hss)\b`), "LMS"},
	{regexp.MustCompile(`\bbls`), "BLS"},
	{regexp.MustCompile(`ecdsa`), "ECDSA"},
	{regexp.MustCompile(`ed25519|ed448|eddsa`), "EdDSA"},
	{regexp.MustCompile(`ecdh|x25519|x448|curve25519`), "ECDH"},
	{regexp.MustCompile(`ffdhe|diffie|\bdhe?\b|\bdh-`), "FFDH"},
	{regexp.MustCompile(`rsa.*pss|pss`), "RSASSA-PSS"},
	{regexp.MustCompile(`rsa.*oaep|oaep`), "RSAES-OAEP"},
	{regexp.MustCompile(`\bdsa`), "DSA"},
	{regexp.MustCompile(`3des|desede|tripledes|triple-des`), "3DES"},
	{regexp.MustCompile(`\bdes\b|^des-`), "DES"},
	{regexp.MustCompile(`\baes`), "AES"},
	{regexp.MustCompile(`chacha20`), "ChaCha20"},
	{regexp.MustCompile(`rc4|arcfour`), "RC4"},
	{regexp.MustCompile(`\brc2`), "RC2"},
	{regexp.MustCompile(`blowfish`), "Blowfish"},
	{regexp.MustCompile(`camellia`), "CAMELLIA"},
	{regexp.MustCompile(`hmac`), "HMAC"},
	{regexp.MustCompile(`pbkdf2`), "PBKDF2"},
	{regexp.MustCompile(`hkdf`), "HKDF"},
	{regexp.MustCompile(`bcrypt`), "bcrypt"},
	{regexp.MustCompile(`scrypt`), "scrypt"},
	{regexp.MustCompile(`argon2`), "Argon2"},
	{regexp.MustCompile(`sha-?1\b|^sha$`), "SHA-1"},
	{regexp.MustCompile(`sha-?3[-_]?(224|256|384|512)?\b|shake`), "SHA-3"},
	{regexp.MustCompile(`sha-?(224|256|384|512)|sha2`), "SHA-2"},
	{regexp.MustCompile(`md5`), "MD5"},
	{regexp.MustCompile(`md4`), "MD4"},
	{regexp.MustCompile(`md2`), "MD2"},
}

var hybridName = regexp.MustCompile(`(x25519|x448|secp|p-?256|p-?384).*ml-?kem|ml-?kem.*(x25519|nistp|secp)`)

var mlkemSize = regexp.MustCompile(`ml-?kem-?(512|768|1024)`)

// classicParts are the classic halves of the hybrids: the name a part gets, and other names the same one can have in a scan
var classicParts = []struct {
	re    *regexp.Regexp
	names []string
}{
	{regexp.MustCompile(`x25519`), []string{"X25519"}},
	{regexp.MustCompile(`x448`), []string{"X448"}},
	{regexp.MustCompile(`secp256|nistp256|p-?256`), []string{"ECDH P-256", "secp256r1"}},
	{regexp.MustCompile(`secp384|nistp384|p-?384`), []string{"ECDH P-384", "secp384r1"}},
}

// hybridParts links every hybrid key exchange to the two it combines. A part the scan did not list itself is added,
// with the places of the hybrid and no level: it is not a finding
func (b *builder) hybridParts() []dependency {
	var out []dependency
	for _, ref := range append([]string{}, b.order...) {
		c := b.comps[ref]
		l := strings.ToLower(c.Name)
		//"A or B" names a choice, not one hybrid
		if c.Crypto == nil || c.Crypto.Algorithm == nil || c.Crypto.Algorithm.Primitive != "combiner" || strings.Contains(l, " or ") {
			continue
		}
		dep := dependency{Ref: ref}
		if m := mlkemSize.FindStringSubmatch(l); m != nil {
			dep.DependsOn = append(dep.DependsOn, b.part(c, "kem", "ML-KEM-"+m[1], "MLKEM"+m[1]))
		}
		for _, p := range classicParts {
			if p.re.MatchString(l) {
				dep.DependsOn = append(dep.DependsOn, b.part(c, "key-agree", p.names...))
				break
			}
		}
		if len(dep.DependsOn) > 0 {
			out = append(out, dep)
		}
	}
	return out
}

// part finds the component of one half of a hybrid under any of its names, or adds it under the first
func (b *builder) part(hybrid *component, primitive string, names ...string) string {
	for _, n := range names {
		ref := "crypto/algorithm/" + slug(n)
		if have, ok := b.comps[ref]; ok && have.Crypto.Algorithm.Primitive == primitive {
			return ref
		}
	}
	ref := b.algorithm(names[0], primitive, 0)
	if c := b.comps[ref]; c.Evidence == nil && hybrid.Evidence != nil {
		for _, o := range hybrid.Evidence.Occurrences {
			o.Context = "part of " + hybrid.Name
			b.occur(ref, o)
		}
	}
	return ref
}

// familyOf is the CycloneDX 1.7 algorithmFamily of an algorithm name (ML-KEM for the hybrids, the post-quantum half
// that makes them count); RSA without a padding is a signature family only when the primitive says so
func familyOf(name, primitive string) string {
	l := strings.ToLower(name)
	if hybridName.MatchString(l) {
		return "ML-KEM"
	}
	for _, f := range families {
		if f.re.MatchString(l) {
			return f.family
		}
	}
	if strings.Contains(l, "rsa") {
		switch primitive {
		case "signature":
			return "RSASSA-PKCS1"
		case "pke":
			return "RSAES-PKCS1"
		}
	}
	return ""
}

// ellipticCurveOf is the CycloneDX 1.7 ellipticCurve of an algorithm name
func ellipticCurveOf(name string) string {
	l := strings.ToLower(name)
	if hybridName.MatchString(l) {
		return ""
	}
	for _, c := range []struct{ match, curve string }{
		{"secp256k1", "secg/secp256k1"},
		{"p-256", "secg/secp256r1"}, {"p256", "secg/secp256r1"}, {"secp256r1", "secg/secp256r1"}, {"prime256v1", "secg/secp256r1"},
		{"p-384", "secg/secp384r1"}, {"p384", "secg/secp384r1"}, {"secp384r1", "secg/secp384r1"},
		{"p-521", "secg/secp521r1"}, {"p521", "secg/secp521r1"}, {"secp521r1", "secg/secp521r1"},
		{"brainpoolp256r1", "brainpool/brainpoolP256r1"}, {"brainpoolp384r1", "brainpool/brainpoolP384r1"}, {"brainpoolp512r1", "brainpool/brainpoolP512r1"},
		{"x25519", "other/Curve25519"}, {"curve25519", "other/Curve25519"}, {"ed25519", "other/Ed25519"},
		{"x448", "other/Curve448"}, {"ed448", "other/Ed448"},
	} {
		if strings.Contains(l, c.match) {
			return c.curve
		}
	}
	return ""
}

func stamp(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format(time.RFC3339)
}

func uuid4() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
