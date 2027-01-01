// Package rules loads YAML detection rules and matches them against source lines.
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/qshiftlabs/qshift/internal/model"
)

// Rule is one detection rule as written in a rule file.
type Rule struct {
	ID          string      `yaml:"id"`
	Language    string      `yaml:"language"`
	Description string      `yaml:"description"`
	Match       Match       `yaml:"match"`
	Finding     FindingSpec `yaml:"finding"`
	Examples    *Examples   `yaml:"examples"`

	Source   string `yaml:"-"`
	patterns []*regexp.Regexp
	atGroups []int
	//{{not_secret}}: tested on the name that is set, not on the whole line
	notName     *regexp.Regexp
	notPatterns []*regexp.Regexp
	needles     needles
	hasNeedles  bool
	keySize     *regexp.Regexp
	level       model.Level
	inventory   bool
}

// Match says when a rule fires.
type Match struct {
	// RequiresImport gates the rule: at least one of these strings must appear in the file.
	RequiresImport []string `yaml:"requires_import"`
	// NotInFile cancels the rule for a file that holds any of these strings (WireGuard peers with a PresharedKey)
	NotInFile []string `yaml:"not_in_file"`
	Patterns  []string `yaml:"patterns"`
	// NotPatterns cancel a match when the same line also matches one of them (RE2 has no lookahead).
	NotPatterns []string `yaml:"not_patterns"`
	// Block extends a match that opens a bracket to the lines up to the closing one (at most
	// MaxBlockLines), and checks NotPatterns against that whole block: a list written over many lines.
	Block bool `yaml:"block"`
	// Setting marks a rule that reports a constant definition (TOKEN_DIGEST = "sha1"): it is left out
	// when the file itself uses the constant, since the line that uses it is reported then.
	Setting bool `yaml:"setting"`
	// Tunnel marks a rule about the classic key exchange of a VPN tunnel: it is left out on the lines of a tunnel
	// that also has a post-quantum method or preshared key, while the other tunnels of the file are reported.
	Tunnel bool `yaml:"tunnel"`
	// NotInScope cancels a match whose own setting holds any of these strings; Scope says what belongs to it:
	// section (an INI block), yaml (a key and what is below it) or object (the JSON object around it).
	NotInScope []string `yaml:"not_in_scope"`
	Scope      string   `yaml:"scope"`
	// NotInDocument is NotInFile for one document of a YAML file with several.
	NotInDocument []string `yaml:"not_in_document"`
	// Library is a name the file must hold (an import), added to RequiresImport.
	Library string `yaml:"library"`
	// Calls are full call names (acme.keys.new_rsa, com.acme.Signer, acme::Signer::new): each becomes a
	// pattern that matches the call written with any tail of its name, so no regular expression is needed.
	Calls []string `yaml:"calls"`
}

// Examples are code a rule must find and code it must not find, run by qshift rules test.
type Examples struct {
	// File is the name the snippets are scanned as; the default comes from the rule's language
	File  string   `yaml:"file"`
	Finds []string `yaml:"finds"`
	Skips []string `yaml:"skips"`
}

// callPart is one part of a call name
var callPart = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)

// callPattern matches a call by its last part, written alone or after any of the parts before it
// (keys.new_rsa(, acme_seal.keys.new_rsa(, new Signer(, Signer::new(), not as a method of another name
func callPattern(call string) (string, error) {
	parts := strings.Split(strings.ReplaceAll(call, "::", "."), ".")
	for _, p := range parts {
		if !callPart.MatchString(p) {
			return "", fmt.Errorf("call %q: write the name as parts joined by . or ::", call)
		}
	}
	last := len(parts) - 1
	head := ""
	for _, p := range parts[:last] {
		head = `(?:` + head + regexp.QuoteMeta(p) + `\s*(?:\.|::)\s*)?`
	}
	//the column is where the call starts, not the character before it
	return `(?:^|[^\w$.:])(?P<at>` + head + regexp.QuoteMeta(parts[last]) + `)\s*\(`, nil
}

// Languages are the rule languages the scanner runs; a rule for any other language would never fire.
var Languages = []string{"python", "csharp", "javascript", "java", "go", "c", "rust", "php", "ruby", "swift", "conf", "k8s", "shell", "terraform", "solidity", "erlang", "dart", "lua", "zig"}

func knownLanguage(lang string) bool {
	for _, l := range Languages {
		if strings.EqualFold(l, lang) {
			return true
		}
	}
	return false
}

// MaxBlockLines bounds Match.Block.
const MaxBlockLines = 40

// FindingSpec is copied into every finding of the rule.
type FindingSpec struct {
	Algorithm  string `yaml:"algorithm"`
	Primitive  string `yaml:"primitive"`
	Level      string `yaml:"level"`
	Confidence string `yaml:"confidence"`
	CNSA2      string `yaml:"cnsa2"`
	Fix        string `yaml:"fix"`
	FixDoc     string `yaml:"fix_doc"`
	// Via names the library default that picks the algorithm (model.Finding.Via)
	Via            string `yaml:"via"`
	KeySizeCapture string `yaml:"key_size_capture"`
	// Downgrade lowers the level when the matched line also matches Pattern (for example usedforsecurity=False)
	// and not NotPattern, and, when Function is set, the function the line is in has a name that matches Function and
	// not NotFunction.
	Downgrade *Downgrade `yaml:"downgrade"`
}

// Downgrade is an optional level override for a recognizable safe usage.
type Downgrade struct {
	Pattern     string `yaml:"pattern"`
	Function    string `yaml:"function"`
	NotFunction string `yaml:"not_function"`
	NotPattern  string `yaml:"not_pattern"`
	Level       string `yaml:"level"`
	Note        string `yaml:"note"`

	re, notRe, fn, notFn *regexp.Regexp
	level                model.Level
}

// Level returns the parsed severity.
func (r *Rule) Level() model.Level { return r.level }

// Inventory reports a rule loaded by LoadInventory.
func (r *Rule) Inventory() bool { return r.inventory }

// DowngradeFor returns the lowered level and its note when every condition of the downgrade holds: the line
// matches its pattern and not its not_pattern, and funcName, the function the line is in ("" when unknown), matches its function
// pattern and not its not_function pattern.
func (r *Rule) DowngradeFor(line, funcName string) (model.Level, string, bool) {
	d := r.Finding.Downgrade
	if d == nil || d.re != nil && !d.re.MatchString(line) || d.notRe != nil && d.notRe.MatchString(line) {
		return "", "", false
	}
	if d.fn != nil && (funcName == "" || !d.fn.MatchString(funcName) || d.notFn != nil && d.notFn.MatchString(funcName)) {
		return "", "", false
	}
	return d.level, d.Note, true
}

// DowngradeByFunction reports a downgrade that needs the name of the function a line is in.
func (r *Rule) DowngradeByFunction() bool {
	return r.Finding.Downgrade != nil && r.Finding.Downgrade.fn != nil
}

// macros a pattern may use; {{secret}} is a name that holds a token, secret, password, IV, OTP or CSRF
// value, or a key with a word that makes it a secret one (apiKey, AES_KEY, session_key), in snake, camel
// or upper case; a bare key is mostly a map or list key, and keyboard or private never match. {{nonce}}
// is a salt or nonce name: often only unique, not secret (request ids, proof-of-work starts); {{shown}} is a
// line that only prints or labels something, so a name in it is mentioned, not used
var macros = strings.NewReplacer(
	"{{secret}}", `(?:\b(?:\w*[_.])?(?:token|secret|passw(?:or)?d|pwd|iv|otp|csrf)s?(?:[_.A-Z0-9]\w*)?\b|\b\w*[a-z0-9](?:Token|Secret|Passw(?:or)?d|Pwd|Iv|IV|Otp|OTP|Csrf|CSRF)s?(?:[_A-Z0-9]\w*)?\b|\b(?:\w*_)?(?:TOKEN|SECRET|PASSW(?:OR)?D|PWD|IV|OTP|CSRF)S?(?:_\w*)?\b|\b\w*?(?i:api|secret|private|priv|encryption|enc|aes|des|hmac|signing|session|master|crypto|cipher|auth|access|shared|wrap|jwt|license|activation)_?(?:[Kk]eys?|KEYS?)(?:[_.A-Z0-9]\w*)?\b)`,
	"{{nonce}}", `(?:\b(?:\w*[_.])?(?:salt|nonce)s?(?:[_.A-Z0-9]\w*)?\b|\b\w*[a-z0-9](?:Salt|Nonce)s?(?:[_A-Z0-9]\w*)?\b|\b(?:\w*_)?(?:SALT|NONCE)S?(?:_\w*)?\b)`,
	"{{shown}}", `(?i)\b(?:printf?|fprintf|snprintf|println!?|eprintln!?|puts|echo|panic!?|throw|raise|cout|cerr|print|log(?:ger)?(?:[.:]+\w+)?|(?:warn|error|info|debug|trace)!?)\s*(?:\(|<<|["'])|\b(?:label|title|description|display_?name|message|tooltip|help|placeholder)\s*(?::=|[:=]|=>)|<(?:option|label|li|p|td)\b`,
	"{{not_secret}}", `(?i)(?:key|token|secret|salt|nonce|iv|otp)s?_?(?:len|length|size|count|num|number|index|idx|id|name|type|bits|delay|timeout|ttl|offset|pos|position|interval|age|version|time|expir\w*)\b`,
)

func expand(ps []string) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = macros.Replace(p)
	}
	return out
}

func (r *Rule) compile() error {
	if (len(r.Match.NotInScope) > 0) != (r.Match.Scope == "section" || r.Match.Scope == "yaml" || r.Match.Scope == "object" || r.Match.Scope == "receiver") {
		return fmt.Errorf("rule %s: not_in_scope needs a scope: section, yaml, object or receiver", r.ID)
	}
	if r.Match.Library != "" && !slices.Contains(r.Match.RequiresImport, r.Match.Library) {
		r.Match.RequiresImport = append(r.Match.RequiresImport, r.Match.Library)
	}
	for _, c := range r.Match.Calls {
		p, err := callPattern(c)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.ID, err)
		}
		r.Match.Patterns = append(r.Match.Patterns, p)
	}
	if e := r.Examples; e != nil && len(e.Finds) == 0 {
		return fmt.Errorf("rule %s: examples need at least one finds entry", r.ID)
	}
	r.Match.Patterns = expand(r.Match.Patterns)
	r.Match.NotPatterns = expand(r.Match.NotPatterns)
	if r.ID == "" {
		return errors.New("rule without id")
	}
	if r.Language == "" {
		return fmt.Errorf("rule %s: language missing", r.ID)
	}
	if !knownLanguage(r.Language) {
		return fmt.Errorf("rule %s: unknown language %q (want one of %s)", r.ID, r.Language, strings.Join(Languages, ", "))
	}
	if len(r.Match.Patterns) == 0 {
		return fmt.Errorf("rule %s: no match.patterns or match.calls", r.ID)
	}
	if r.Finding.Algorithm == "" {
		return fmt.Errorf("rule %s: finding.algorithm missing", r.ID)
	}
	lvl, err := model.ParseLevel(r.Finding.Level)
	switch {
	case r.inventory && r.Finding.Level != "":
		return fmt.Errorf("rule %s: inventory rules have no level", r.ID)
	case r.inventory:
		lvl = model.LevelOK
	case err != nil:
		return fmt.Errorf("rule %s: %w", r.ID, err)
	}
	r.level = lvl
	r.patterns = r.patterns[:0]
	r.atGroups = r.atGroups[:0]
	for _, p := range r.Match.Patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("rule %s: pattern %q: %w", r.ID, p, err)
		}
		r.patterns = append(r.patterns, re)
		r.atGroups = append(r.atGroups, max(re.SubexpIndex("at"), 0))
	}
	r.needles, r.hasNeedles = needlesOf(r.Match.Patterns)
	r.notPatterns = r.notPatterns[:0]
	r.notName = nil
	for _, p := range r.Match.NotPatterns {
		if p == macros.Replace("{{not_secret}}") {
			r.notName = regexp.MustCompile(p)
			continue
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("rule %s: not_pattern %q: %w", r.ID, p, err)
		}
		r.notPatterns = append(r.notPatterns, re)
	}
	if r.Finding.KeySizeCapture != "" {
		re, err := regexp.Compile(r.Finding.KeySizeCapture)
		if err != nil {
			return fmt.Errorf("rule %s: key_size_capture: %w", r.ID, err)
		}
		if re.NumSubexp() < 1 {
			return fmt.Errorf("rule %s: key_size_capture needs one capture group", r.ID)
		}
		r.keySize = re
	}
	if d := r.Finding.Downgrade; d != nil {
		if d.Pattern == "" && d.Function == "" {
			return fmt.Errorf("rule %s: downgrade needs a pattern or a function", r.ID)
		}
		if d.Pattern != "" {
			re, err := regexp.Compile(d.Pattern)
			if err != nil {
				return fmt.Errorf("rule %s: downgrade.pattern invalid: %v", r.ID, err)
			}
			d.re = re
		}
		if d.NotPattern != "" {
			re, err := regexp.Compile(d.NotPattern)
			if err != nil || d.Pattern == "" {
				return fmt.Errorf("rule %s: downgrade.not_pattern needs a valid pattern too: %v", r.ID, err)
			}
			d.notRe = re
		}
		if d.Function != "" {
			re, err := regexp.Compile(d.Function)
			if err != nil {
				return fmt.Errorf("rule %s: downgrade.function invalid: %v", r.ID, err)
			}
			d.fn = re
		}
		if d.NotFunction != "" {
			re, err := regexp.Compile(d.NotFunction)
			if err != nil || d.Function == "" {
				return fmt.Errorf("rule %s: downgrade.not_function needs a valid function pattern too: %v", r.ID, err)
			}
			d.notFn = re
		}
		lvl, err := model.ParseLevel(d.Level)
		if err != nil {
			return fmt.Errorf("rule %s: downgrade: %w", r.ID, err)
		}
		//the same level is allowed: then only the note is added
		if lvl.Rank() > r.level.Rank() {
			return fmt.Errorf("rule %s: downgrade.level must not be above %s", r.ID, r.level)
		}
		d.level = lvl
	}
	return nil
}

// Gate reports whether the file content passes the import check.
func (r *Rule) Gate(content []byte) bool {
	for _, s := range r.Match.NotInFile {
		if bytes.Contains(content, []byte(s)) {
			return false
		}
	}
	if len(r.Match.RequiresImport) == 0 {
		return true
	}
	for _, s := range r.Match.RequiresImport {
		if bytes.Contains(content, []byte(s)) {
			return true
		}
		//a leading newline means start of a line, and the file's first line has none
		if rest, ok := strings.CutPrefix(s, "\n"); ok && bytes.HasPrefix(content, []byte(rest)) {
			return true
		}
	}
	return false
}

// ScopeCancelled reports whether the setting a match belongs to holds one of the NotInScope strings.
func (r *Rule) ScopeCancelled(scope string) bool {
	//the keys of an INI file have no case
	fold := r.Match.Scope == "section"
	if fold {
		scope = strings.ToLower(scope)
	}
	for _, s := range r.Match.NotInScope {
		if fold {
			s = strings.ToLower(s)
		}
		if strings.Contains(scope, s) {
			return true
		}
	}
	return false
}

// MatchLine returns the 0-based byte offset of the first pattern match, or -1.
func (r *Rule) MatchLine(line string) int { return r.MatchCode(line, line) }

// MatchCode is MatchLine with the NotPatterns tested on code, the line without its comments: a plan in a comment
// (//TODO: X25519MLKEM768) is no setting. The patterns see the whole line, so a comment told wrong hides nothing.
func (r *Rule) MatchCode(line, code string) int {
	//the words every match holds, checked first: far cheaper than the patterns
	if r.hasNeedles {
		lower := ""
		if len(r.needles.fold) > 0 {
			lower = strings.ToLower(line)
		}
		if !r.needles.anyIn(line, lower) {
			return -1
		}
	}
	at, head := -1, ""
	for i, re := range r.patterns {
		//a pattern with a group named at reports where that group starts
		if g := r.atGroups[i]; g > 0 {
			if loc := re.FindStringSubmatchIndex(line); loc != nil {
				at = loc[2*g]
				break
			}
			continue
		}
		if loc := re.FindStringIndex(line); loc != nil {
			at, head = loc[0], line[loc[0]:loc[1]]
			break
		}
	}
	if at < 0 {
		return -1
	}
	//token = ...(token_length): only the name that gets the value counts
	if r.notName != nil {
		if k := strings.IndexAny(head, "=:"); k >= 0 {
			head = head[:k]
		}
		if r.notName.MatchString(head) {
			return -1
		}
	}
	for _, re := range r.notPatterns {
		if re.MatchString(code) {
			return -1
		}
	}
	return at
}

// MayMatch is a quick check over a whole file: false means no line can match. lower is text in lower
// case, only needed when FoldsCase is true.
func (r *Rule) MayMatch(text, lower string) bool {
	return !r.hasNeedles || r.needles.anyIn(text, lower)
}

// FoldsCase reports whether MayMatch needs the lower case text.
func (r *Rule) FoldsCase() bool { return r.hasNeedles && len(r.needles.fold) > 0 }

// BlockCancelled reports whether a NotPattern matches the block of a Match.Block rule.
func (r *Rule) BlockCancelled(block string) bool {
	for _, re := range r.notPatterns {
		if re.MatchString(block) {
			return true
		}
	}
	return false
}

// KeySize extracts a key size from text, 0 when the rule has no capture or nothing matches.
func (r *Rule) KeySize(text string) int {
	if r.keySize == nil {
		return 0
	}
	m := r.keySize.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// Load reads every .yaml / .yml file in fsys. A file may hold several rules as YAML documents.
func Load(fsys fs.FS) ([]*Rule, error) { return load(fsys, false) }

// LoadInventory reads inventory rules: cryptography that is fine to keep. Their matches are listed in
// the CBOM only, never as findings, so they have no level, and a group of algorithm names in them
// ("SHA-2/SHA-3") stands for every name of those families the matched line shows.
func LoadInventory(fsys fs.FS) ([]*Rule, error) { return load(fsys, true) }

func load(fsys fs.FS, inventory bool) ([]*Rule, error) {
	var out []*Rule
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := path.Ext(p)
		if d.IsDir() || (ext != ".yaml" && ext != ".yml") {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		for {
			r := Rule{inventory: inventory}
			if err := dec.Decode(&r); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return fmt.Errorf("%s: %w", p, err)
			}
			r.Source = p
			if err := r.compile(); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			out = append(out, &r)
		}
		return nil
	})
	return out, err
}

// Set is a validated collection of rules, indexed by language.
type Set struct {
	all    []*Rule
	byLang map[string][]*Rule
	byID   map[string]*Rule
}

// NewSet checks that ids are unique and indexes the rules.
func NewSet(groups ...[]*Rule) (*Set, error) {
	s := &Set{byLang: map[string][]*Rule{}, byID: map[string]*Rule{}}
	for _, g := range groups {
		for _, r := range g {
			if prev, ok := s.byID[r.ID]; ok {
				return nil, fmt.Errorf("duplicate rule id %s (%s and %s)", r.ID, prev.Source, r.Source)
			}
			s.byID[r.ID] = r
			s.all = append(s.all, r)
			lang := strings.ToLower(r.Language)
			s.byLang[lang] = append(s.byLang[lang], r)
		}
	}
	sort.Slice(s.all, func(i, j int) bool { return s.all[i].ID < s.all[j].ID })
	return s, nil
}

// All returns all rules sorted by id.
func (s *Set) All() []*Rule { return s.all }

// ForLanguage returns the rules of one language.
func (s *Set) ForLanguage(lang string) []*Rule { return s.byLang[lang] }

// Get returns a rule by id.
func (s *Set) Get(id string) *Rule { return s.byID[id] }
