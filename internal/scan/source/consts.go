package source

import (
	"bytes"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// A crypto call often names its algorithm or key size through a constant set a few lines up
// (HASH_ALG = "sha1" ... hashlib.new(HASH_ALG)). Lines that use such a constant are matched a second
// time with the value put in its place.
var (
	//NAME = "sha1", private static final String NAME = "DSA";, const char *NAME = "SHA1";, NAME := 1024
	constDef = regexp.MustCompile(`^\s*(?:export\s+)?(?:(?:public|private|protected|internal|static|final|readonly|const|let|var|val|constexpr)\s+)*(?:[A-Za-z_][\w.<>\[\]]*[\s*]+)?\*?(?:const\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.\[\]|]+\s*)?:?=\s*(?:(["'])([A-Za-z0-9/_.\-]{2,40})["']|(\d{3,5}))\s*;?\s*(?:(?://|#).*)?$`)
	//#define NAME "SHA1"
	constDefine = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\s+(?:(["'])([A-Za-z0-9/_.\-]{2,40})["']|(\d{3,5}))\s*$`)
	//#define NAME EVP_sha1, a C name for another identifier (a digest getter, a hash type constant)
	constDefineIdent = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w{2,40})\s*(?://.*|/\*.*\*/\s*)?$`)
	//a setting read from the environment with a default: os.environ.get("X", "sha1"), process.env.X || "sha1"
	envDefault = []*regexp.Regexp{
		regexp.MustCompile(`(?:\bos\.environ\.get|\bos\.getenv|\bSystem\.getProperty|\bSystem\.getenv\(\)\.getOrDefault|\bENV\.fetch)\s*\(\s*["'][^"'\n]*["']\s*,\s*(["'])([A-Za-z0-9/_.\-]{2,40})["']\s*\)`),
		regexp.MustCompile(`\bprocess\.env(?:\.\w+|\[\s*["'][^"'\n]+["']\s*\])\s*(?:\|\||\?\?)\s*(["'])([A-Za-z0-9/_.\-]{2,40})["']`),
	}
	//a property of an object or dict literal: legacyPinBlock: "des-ede3-cbc", or "legacy": "md5",
	propDef = regexp.MustCompile(`^\s*(["']?)([A-Za-z_]\w*)(["']?)\s*:\s*(["'])([A-Za-z0-9/_.\-]{2,40})["']\s*,?\s*(?:(?://|#).*)?$`)
	//Python: from x import rsa as kp, import hashlib as hl
	pyImport = regexp.MustCompile(`^\s*(?:(?:try|else|finally|(?:except|if|with)\b[^:]*)\s*:\s*)?(?:from\s+([\w.]+)\s+)?import\s+(.*)$`)
	pyName   = regexp.MustCompile(`^\s*([\w.]+)(?:\s+as\s+(\w+))?\s*$`)
	//the name after def or class is a new name, not a use of an imported one
	pyDefName = regexp.MustCompile(`^(\s*)(?:async\s+)?(?:def|class)\s+(\w+)`)
	//modules of the cryptography package whose functions and classes rules name with the module before them (rsa.generate_private_key)
	pycaModule = regexp.MustCompile(`^cryptography\.hazmat\.[\w.]*\b(rsa|ec|dsa|dh|hashes|algorithms|padding)$`)
	//Go import with a name: fp "crypto/sha1", import . "crypto/md5"
	goImportAs = regexp.MustCompile(`^\s*(?:import\s+)?([A-Za-z_]\w*|\.)\s+"([\w./\-]+)"\s*(?://.*)?$`)
	//Rust: use ring as r; use p256::ecdsa as sig; extern crate rsa as r;
	rustUseAs = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use|extern\s+crate)\s+(?:::)?(\w+(?:::\w+)*)\s+as\s+(\w+)\s*;`)
	//Kotlin: import org.bouncycastle.crypto.modes.ChaCha20Poly1305 as BeaconCipher
	kotlinImportAs = regexp.MustCompile(`^\s*import\s+[\w.]*\b(\w+)\s+as\s+(\w+)\s*;?\s*$`)
	//Java: import static java.security.KeyPairGenerator.getInstance;
	javaStatic = regexp.MustCompile(`^\s*import\s+static\s+[\w.]*\b(\w+)\.(\w+)\s*;`)
	//C#: using Signer = Org.BouncyCastle.Crypto.Signers.Ed25519Signer; C++: using Key = Botan::Ed25519_PrivateKey;
	usingAs = regexp.MustCompile(`^\s*(?:global\s+)?using\s+(\w+)\s*=\s*(?:\w+(?:\.|::))*(\w+)\s*;`)
	//JavaScript: import { createHash as digest } from 'crypto', also with one name per line
	jsImportList = regexp.MustCompile(`^\s*import\b[^{]*\{([^}]*)\}`)
	jsAsLine     = regexp.MustCompile(`^\s*(\w+)\s+as\s+(\w+)\s*,?\s*$`)
	jsAsPart     = regexp.MustCompile(`(?:^|,)\s*(\w+)\s+as\s+(\w+)\s*(?:,|$)`)
	//const { createHash: digest } = require('crypto')
	jsRequireList = regexp.MustCompile(`^\s*(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:require\s*\(|await\s+import\s*\()`)
	jsRenamePart  = regexp.MustCompile(`(?:^|,)\s*(\w+)\s*:\s*(\w+)\s*(?:,|$)`)
	goVersion     = regexp.MustCompile(`^v\d+$`)
	//an exported call with no package before it, the form a dot import allows
	goBareCall = regexp.MustCompile(`(^|[^\w.])([A-Z]\w*\s*\()`)
	//only values that can name an algorithm or a key size are put in
	algValue = regexp.MustCompile(`(?i)md[245]|sha|des|rc[24]|rsa|dsa|ecdh|ecdsa|^ec$|^dh|diffie|ed25519|ed448|x25519|x448|aes|blowfish|chacha|ml-?kem|ml-?dsa|slh|kyber|dilithium|tls|ssl|secp|prime\d|p-?(256|384|521)|curve|hmac`)
	keySizes = map[string]bool{"192": true, "224": true, "256": true, "384": true, "512": true, "521": true, "768": true,
		"1024": true, "1536": true, "2048": true, "3072": true, "4096": true, "8192": true}
)

// constLangs are the rule languages whose files get constants put in; config, manifests and shell
// have their own variable syntax
var constLangs = map[string]bool{"python": true, "java": true, "csharp": true, "javascript": true, "go": true, "c": true,
	"php": true, "ruby": true, "rust": true, "swift": true}

// def1 is one definition of a name
type def1 struct {
	value string
	line  int
}

// withConstants returns, for each line that uses a constant defined once in the file, the line with
// the constant's value in its place ("" for every other line); nil when the file has none. Object and
// dict properties (CIPHERS.legacy, CFG["legacy"]) and Python import aliases count as constants too.
// used holds the lines that define a constant the file uses.
//
// A name set more than once has the value of the last definition above in the same function. more holds the line with
// the other values of that function: both branches of an if count.
func withConstants(lang string, lines []string, comments []bool) (out []string, used map[int]bool, more map[int][]string) {
	if !constLangs[lang] {
		return nil, nil, nil
	}
	type def struct {
		value string
		line  int
		count int
		//all definitions, when there are several with different values
		all  []def1
		same bool
		//lines already noted as used
		marked bool
	}
	defs := map[string]*def{}
	props := map[string]*def{}
	add := func(to map[string]*def, name, value string, i int) {
		if d, ok := to[name]; ok {
			d.count++
			d.same = d.same && strings.EqualFold(d.value, value)
			d.all = append(d.all, def1{value, i})
			return
		}
		to[name] = &def{value: value, line: i, count: 1, all: []def1{{value, i}}, same: true}
	}
	aliases := map[string]string{}
	var dotPkgs []string
	var py pyScopes
	if lang == "python" {
		py = pythonScopes(lines, comments)
		for name := range py {
			aliases[name] = ""
		}
	}
	for i, line := range lines {
		if comments[i] {
			continue
		}
		if lang == "go" && strings.Contains(line, `"`) {
			if m := goImportAs.FindStringSubmatch(line); m != nil {
				if pkg := goPackageName(m[2]); m[1] == "." {
					dotPkgs = append(dotPkgs, pkg)
				} else if m[1] != "_" && m[1] != pkg {
					aliases[m[1]] = pkg
				}
				continue
			}
		}
		if lang == "rust" {
			if path, name, ok := rustAlias(line); ok {
				if name != "_" && path != name {
					aliases[name] = path
				}
				continue
			}
		}
		if lang == "python" && strings.Contains(line, "import") && pyImport.MatchString(line) && !strings.Contains(line, ";") {
			continue
		}
		if a, isImport := renamedImports(lang, line); isImport {
			for name, target := range a {
				//the same name taken from two classes says nothing
				if old, ok := aliases[name]; ok && old != target {
					target = name
				}
				aliases[name] = target
			}
			continue
		}
		if strings.Contains(line, ":") {
			if m := propDef.FindStringSubmatch(line); m != nil && m[1] == m[3] {
				if algValue.MatchString(m[5]) {
					add(props, m[2], m[4]+m[5]+m[4], i)
				}
				continue
			}
		}
		if !strings.Contains(line, "=") && !strings.Contains(line, "define") {
			continue
		}
		if strings.Contains(line, "env") || strings.Contains(line, "ENV") || strings.Contains(line, "getProperty") {
			for _, re := range envDefault {
				line = re.ReplaceAllString(line, "$1$2$1")
			}
		}
		m := constDef.FindStringSubmatch(line)
		if m == nil {
			m = constDefine.FindStringSubmatch(line)
		}
		if m == nil && lang == "c" {
			if d := constDefineIdent.FindStringSubmatch(line); d != nil && d[1] != d[2] && algValue.MatchString(d[2]) {
				add(defs, d[1], d[2], i)
			}
			continue
		}
		if m == nil {
			continue
		}
		value := m[4]
		if m[3] != "" {
			value = m[2] + m[3] + m[2]
		}
		if (m[3] != "" && !algValue.MatchString(m[3])) || (m[4] != "" && !keySizes[m[4]]) {
			continue
		}
		add(defs, m[1], value, i)
	}
	//functions, only read when needed
	var fns []string
	fnOf := func(i int) string {
		if fns == nil {
			if fns = funcNames(lang, lines, comments); fns == nil {
				fns = make([]string, len(lines))
			}
		}
		return fns[i]
	}
	//the value a name has outside functions, when it is always the same
	type fileValue struct {
		def1
		ok bool
	}
	fileValues := map[*def]fileValue{}
	ofFile := func(d *def) fileValue {
		v, done := fileValues[d]
		if done {
			return v
		}
		for _, one := range d.all {
			if fnOf(one.line) != "" {
				continue
			}
			if v.ok && !strings.EqualFold(v.value, one.value) {
				v.ok = false
				break
			}
			v = fileValue{one, true}
		}
		fileValues[d] = v
		return v
	}
	//valueAt is the value of a name on line i, and the other values it can have there
	valueAt := func(d *def, i int) (value string, line int, others []string, ok bool) {
		if d.same {
			return d.value, d.line, nil, true
		}
		n := sort.Search(len(d.all), func(k int) bool { return d.all[k].line >= i })
		var mine []def1
		for k := n - 1; k >= max(n-2*maxVariants, 0); k-- {
			if fn := fnOf(i); fn != "" && fnOf(d.all[k].line) == fn {
				mine = append(mine, d.all[k])
			}
		}
		if len(mine) == 0 {
			v := ofFile(d)
			return v.value, v.line, nil, v.ok
		}
		for k, one := range mine[1:] {
			if one.value != mine[0].value && !setAgain(lines, one.line, mine[:k+1]) {
				others = append(others, one.value)
			}
		}
		//of several key sizes the largest: too small only when all of them are
		best := mine[0].value
		if n, err := strconv.Atoi(best); err == nil {
			for _, o := range others {
				if m, err := strconv.Atoi(o); err == nil && m > n {
					best, n = o, m
				}
			}
			others = nil
		}
		return best, mine[0].line, others, true
	}
	//types declared in this file
	var types map[string]bool
	//owned reports whether a prefix means this file: a class of it, or the object itself for a field
	owned := func(prefix string, d *def) bool {
		name := strings.Trim(prefix, "$.:->")
		switch name {
		case "self", "cls", "this", "static":
			return ofFile(d).ok
		}
		if types == nil {
			types = map[string]bool{}
			for k, l := range lines {
				if !comments[k] {
					for _, m := range typeDecl.FindAllStringSubmatch(l, -1) {
						types[m[1]] = true
					}
				}
			}
		}
		if k := strings.LastIndexAny(name, ".:"); k >= 0 {
			name = name[k+1:]
		}
		return types[name]
	}
	once := func(from map[string]*def, all bool) []string {
		var names []string
		for n, d := range from {
			if all || d.count == 1 {
				names = append(names, regexp.QuoteMeta(n))
			}
		}
		return names
	}
	//names used bare after a dot import belong to that package; with two dot imports it is unclear which
	dotPkg := ""
	if len(dotPkgs) == 1 {
		dotPkg = dotPkgs[0]
	}
	var use, propUse, aliasUse *regexp.Regexp
	if names := once(defs, true); len(names) > 0 {
		use = regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\b`)
	}
	if names := once(props, false); len(names) > 0 {
		alt := strings.Join(names, "|")
		propUse = regexp.MustCompile(`\b[A-Za-z_][\w.]*(?:\.(` + alt + `)\b|\[\s*["'](` + alt + `)["']\s*\])`)
	}
	if len(aliases) > 0 {
		var names []string
		for a := range aliases {
			names = append(names, regexp.QuoteMeta(a))
		}
		before, after := `(^|[^\w.])(`, `)(\s*[.(])`
		if lang == "rust" {
			before, after = `(^|[^\w.:])(`, `)(::)`
		}
		if lang == "python" {
			//also getattr(hl, "md5")
			after = `)(\s*[.(]|\s*,\s*["'])`
		}
		if lang == "c" {
			//also a variable of the renamed type: const ManifestKey key(rng);
			before, after = `(^|[^\w.:])(`, `)(\s*[.({]|::|\s+\w+\s*[({;=])`
		}
		aliasUse = regexp.MustCompile(before + strings.Join(names, "|") + after)
	}
	if use == nil && propUse == nil && aliasUse == nil && dotPkg == "" {
		return nil, nil, nil
	}
	out = make([]string, len(lines))
	used = map[int]bool{}
	more = map[int][]string{}
	found := false
	for i, line := range lines {
		if comments[i] {
			continue
		}
		s := line
		if use != nil && use.MatchString(s) {
			var b strings.Builder
			last := 0
			for _, m := range use.FindAllStringIndex(s, -1) {
				n := s[m[0]:m[1]]
				//the name being set here (a keyword argument, an assignment) is not a use of the constant
				rest := strings.TrimLeft(s[m[1]:], " \t")
				if strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") {
					continue
				}
				value, at, others, ok := valueAt(defs[n], i)
				if !ok || at == i {
					continue
				}
				//self.ALG, this.algo, Hashes.ALG: the value takes the place of the whole name
				from := m[0]
				if q := ownPrefix.FindString(s[max(last, from-200):from]); q != "" {
					if !owned(q, defs[n]) {
						continue
					}
					from -= len(q)
				}
				for _, o := range others {
					if len(more[i]) < maxVariants {
						more[i] = append(more[i], s[:from]+o+s[m[1]:])
					}
				}
				b.WriteString(s[last:from])
				b.WriteString(value)
				used[at] = true
				if d := defs[n]; d.same && !d.marked {
					d.marked = true
					for _, one := range d.all {
						used[one.line] = true
					}
				}
				last = m[1]
			}
			b.WriteString(s[last:])
			s = b.String()
		}
		if propUse != nil {
			s = propUse.ReplaceAllStringFunc(s, func(x string) string {
				m := propUse.FindStringSubmatch(x)
				name := m[1] + m[2]
				return props[name].value
			})
		}
		if aliasUse != nil {
			head := ""
			if lang == "python" {
				head = pyDefName.FindString(s)
			}
			s = head + aliasUse.ReplaceAllStringFunc(s[len(head):], func(x string) string {
				m := aliasUse.FindStringSubmatch(x)
				target := aliases[m[2]]
				if lang == "python" {
					target = py.at(m[2], i)
				}
				return m[1] + target + m[3]
			})
		}
		if dotPkg != "" {
			s = goBareCall.ReplaceAllString(s, "${1}"+dotPkg+".${2}")
		}
		if s != line {
			out[i] = s
			found = true
		}
	}
	if !found {
		return nil, nil, nil
	}
	return out, used, more
}

var typeDecl = regexp.MustCompile(`\b(?:enum\s+(?:class|struct)|class|interface|object|struct|enum|record|trait|module|namespace|impl|extension)\s+([A-Za-z_]\w*)`)

// setAgain reports whether one of the later definitions always replaces the one on line i: it is not deeper, and no
// other branch starts between them
func setAgain(lines []string, i int, later []def1) bool {
	depth := indentOf(lines[i])
	for _, l := range later {
		d := indentOf(lines[l.line])
		if d > depth {
			continue
		}
		branch := false
		for k := i + 1; k < l.line && !branch; k++ {
			branch = strings.TrimSpace(lines[k]) != "" && indentOf(lines[k]) < d
		}
		if !branch {
			return true
		}
	}
	return false
}

// ownPrefix is the object or class in front of a constant of the same file
var ownPrefix = regexp.MustCompile(`(?:\$?\b(?:self|cls|this|static)(?:\.|->|::)|\b(?:[A-Z]\w*(?:\.|::))+)$`)

// pyImportLines is the most lines one Python import list is read over
const pyImportLines = 100

// pyBinding is what a Python name stands for on the lines from (included) to to (not included)
type pyBinding struct {
	from, to int
	local    bool
	target   string
}

// pyScopes are the names a Python file imports or defines, with where each meaning holds
type pyScopes map[string][]pyBinding

// at is what name stands for on line i: the last import before it in the same function, then the last one of the
// file, then a later one of the file (a function above the import)
func (p pyScopes) at(name string, i int) string {
	best, rank := name, 0
	for _, b := range p[name] {
		r := 1
		switch {
		case b.local && (i < b.from || i >= b.to):
			continue
		case b.local:
			r = 3
		case i >= b.from:
			r = 2
		}
		if r > rank || r == rank && r > 1 {
			best, rank = b.target, r
		}
	}
	return best
}

// pythonScopes reads the imports of a Python file; an import inside a function holds in that function only, and
// a def or class at the top of the file takes its name over. Text in triple quotes is no code.
func pythonScopes(lines []string, comments []bool) pyScopes {
	p := pyScopes{}
	text := pyTextLines(lines)
	skip := func(i int) bool { return comments[i] || text[i] || strings.TrimSpace(lines[i]) == "" }
	for i, line := range lines {
		if skip(i) {
			continue
		}
		if m := pyDefName.FindStringSubmatch(line); m != nil && m[1] == "" {
			p[m[2]] = append(p[m[2]], pyBinding{from: i, target: m[2]})
			continue
		}
		if !strings.Contains(line, "import") {
			continue
		}
		b := pyBinding{from: i, to: len(lines)}
		scoped := false
		pythonImports(lines[i:], func(name, target string) {
			if !scoped {
				scoped = true
				depth := pyIndent(line)
				for j := i - 1; j >= 0 && depth > 0; j-- {
					if skip(j) || pyIndent(lines[j]) >= depth {
						continue
					}
					depth = pyIndent(lines[j])
					if d := pyDefName.FindString(lines[j]); d != "" && !strings.Contains(d, "class ") {
						b.local = true
						for b.to = i + 1; b.to < len(lines) && (skip(b.to) || pyIndent(lines[b.to]) > depth); b.to++ {
						}
						break
					}
				}
			}
			b.target = target
			p[name] = append(p[name], b)
		})
	}
	//only names that stand for something else somewhere
	for name, bs := range p {
		if !slices.ContainsFunc(bs, func(b pyBinding) bool { return b.target != name }) {
			delete(p, name)
		}
	}
	return p
}

func pyIndent(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// pyTextLines marks the lines that start inside a triple-quoted string (a docstring with example code)
func pyTextLines(lines []string) []bool {
	out := make([]bool, len(lines))
	quote := ""
	for i, line := range lines {
		out[i] = quote != ""
		for k := 0; k < len(line); k++ {
			c := line[k]
			switch {
			case c == '\\' && quote != "":
				k++
			case quote != "":
				if strings.HasPrefix(line[k:], quote) {
					k += len(quote) - 1
					quote = ""
				}
			case c == '#':
				k = len(line)
			case c == '"' || c == '\'':
				quote = string(c)
				if three := strings.Repeat(quote, 3); strings.HasPrefix(line[k:], three) {
					quote = three
					k += 2
				}
			}
		}
		//a string in single quotes ends with its line
		if len(quote) == 1 {
			quote = ""
		}
	}
	return out
}

// pythonImports reads the Python imports that start on the first line and hands over the names they give with the
// original; a list in parentheses or after a backslash goes on over the next lines.
func pythonImports(lines []string, bind func(name, target string)) {
	parts := strings.Split(lines[0], ";")
	for i, stmt := range parts {
		m := pyImport.FindStringSubmatch(stmt)
		if m == nil {
			continue
		}
		list := pyUncomment(m[2])
		if i == len(parts)-1 {
			for n := 1; n < len(lines) && n < pyImportLines; n++ {
				open := strings.Contains(list, "(") && !strings.Contains(list, ")")
				cut, more := strings.CutSuffix(strings.TrimRight(list, " \t\r"), `\`)
				if !open && !more {
					break
				}
				list = cut + " " + pyUncomment(lines[n])
			}
		}
		list = strings.NewReplacer("(", " ", ")", " ").Replace(list)
		module := ""
		if p := pycaModule.FindStringSubmatch(m[1]); p != nil {
			module = p[1] + "."
		}
		for _, part := range strings.Split(list, ",") {
			a := pyName.FindStringSubmatch(part)
			if a == nil {
				continue
			}
			name := a[2]
			if name == "" {
				name = a[1]
			}
			if !strings.Contains(name, ".") {
				bind(name, module+a[1])
			}
		}
	}
}

// pyUncomment cuts a comment off a line of an import list, which has no strings
func pyUncomment(s string) string {
	s, _, _ = strings.Cut(s, "#")
	return s
}

// renamedImports reads one import line of Java, Kotlin, C#, C++ or JavaScript: the names the file gives
// to imported ones (alias to original), and whether the line is an import that renames
func renamedImports(lang, line string) (map[string]string, bool) {
	out := map[string]string{}
	put := func(ms [][]string) {
		for _, m := range ms {
			if m[1] != m[2] {
				out[m[2]] = m[1]
			}
		}
	}
	switch lang {
	case "java":
		if !strings.Contains(line, "import") {
			return nil, false
		}
		if m := kotlinImportAs.FindStringSubmatch(line); m != nil {
			out[m[2]] = m[1]
		} else if m := javaStatic.FindStringSubmatch(line); m != nil {
			out[m[2]] = m[1] + "." + m[2]
		}
	case "csharp", "c":
		if !strings.Contains(line, "using") {
			return nil, false
		}
		if m := usingAs.FindStringSubmatch(line); m != nil && m[1] != m[2] {
			out[m[1]] = m[2]
		}
	case "javascript":
		if strings.Contains(line, " as ") {
			if m := jsAsLine.FindStringSubmatch(line); m != nil {
				put([][]string{m})
			} else if m := jsImportList.FindStringSubmatch(line); m != nil {
				//a comma ends one part and starts the next
				for _, part := range strings.Split(m[1], ",") {
					put(jsAsPart.FindAllStringSubmatch(part, 1))
				}
			}
		} else if strings.Contains(line, "require") || strings.Contains(line, "import(") {
			if m := jsRequireList.FindStringSubmatch(line); m != nil {
				for _, part := range strings.Split(m[1], ",") {
					put(jsRenamePart.FindAllStringSubmatch(part, 1))
				}
			}
		}
	}
	return out, len(out) > 0
}

// rustAlias reads a renamed Rust import: use ring as r; gives ring and r
func rustAlias(line string) (path, name string, ok bool) {
	if !strings.Contains(line, " as ") {
		return "", "", false
	}
	m := rustUseAs.FindStringSubmatch(line)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// rustAliasedCrates are the paths of the renamed Rust imports (use ring as r;) written as ring::, the form
// rules look for to tell that a file uses the crate; nil when the file renames none
func rustAliasedCrates(content []byte) []byte {
	if !bytes.Contains(content, []byte(" as ")) {
		return nil
	}
	var out []byte
	for _, line := range SplitLines(content) {
		if path, _, ok := rustAlias(line); ok {
			out = append(out, "\n"+path+"::"...)
		}
	}
	return out
}

// goPackageName is the name a Go import path is used by when the import gives none: its last element,
// skipping a major version element (github.com/golang-jwt/jwt/v5) and a gopkg.in version (yaml.v3)
func goPackageName(path string) string {
	parts := strings.Split(path, "/")
	name := parts[len(parts)-1]
	if goVersion.MatchString(name) && len(parts) > 1 {
		name = parts[len(parts)-2]
	}
	if i := strings.Index(name, ".v"); i > 0 {
		name = name[:i]
	}
	return strings.ReplaceAll(name, "-", "_")
}
