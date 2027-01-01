package source

import (
	"regexp"
	"strings"
)

// A crypto call often gets its algorithm through a parameter of a small function in the same file:
// digest(String algorithm, byte[] data) { MessageDigest.getInstance(algorithm) } called as digest("MD5", b).
// The body lines that use such a parameter are matched again with the literal each call passes, at the
// line of the call, and with the parameter's default value (def f(alg="sha1")), at the body line.

// variant is a line matched in place of a file line, with the note the finding gets
type variant struct {
	text, note string
}

const (
	noteArg     = " (algorithm passed in as an argument in this file)"
	noteDefault = " (algorithm from a parameter default in this file)"
	noteConst   = " (one of the algorithms a name is set to in this function)"
	//bounds that keep the work small on big files
	maxBodyLines = 80
	maxVariants  = 8
	//a signature or call with one argument per line
	maxArgLines = 30
)

var paramLangs = map[string]bool{"python": true, "javascript": true, "java": true, "csharp": true, "go": true, "c": true}

var (
	pyDef = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)`)
	goDef = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(([^)]*)\)`)
	jsDef = []*regexp.Regexp{
		regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(([^)]*)\)`),
		regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::\s*[^=]+)?=>`),
		regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|async|readonly|override)\s+)*(\w+)\s*\(([^)]*)\)\s*(?::\s*[^{=]+)?\{`),
	}
	//Java, C#, C and Kotlin: a type (or fun) before the name, then the parameters and a body
	cDef  = regexp.MustCompile(`^\s*(?:@\w+(?:\([^)]*\))?\s+)*((?:[\w<>\[\],.?*&:]+\s+)+)\*?&?(\w+)\s*\(([^)]*)\)\s*(?:const\s*)?(?:throws\s+[\w.,\s]+)?(?::\s*[\w<>?.]+\s*)?(?:\{.*|=.*)?$`)
	cWord = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "new": true,
		"else": true, "throw": true, "await": true, "sizeof": true, "using": true, "lock": true, "foreach": true, "case": true,
		"do": true, "typeof": true, "delete": true, "yield": true, "goto": true}
	identRe   = regexp.MustCompile(`[A-Za-z_]\w*`)
	literalRe = regexp.MustCompile(`^(["'])([A-Za-z0-9/_.\-]{2,40})["']$`)
	//a function or constructor passed by name: hashlib.sha1, des.NewTripleDESCipher
	refRe   = regexp.MustCompile(`^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$`)
	kwArgRe = regexp.MustCompile(`^(\w+)\s*=\s*([^=].*)$`)
)

type param struct {
	name, def string
}

type fn struct {
	name   string
	line   int //where the name is written, so the definition is not taken for a call
	col    int
	params []param
	req    int
	uses   []int //body lines that use a parameter
}

// withParams returns the variants of each line, by line index; nil when there are none. lines may
// already have the file's constants put in.
func withParams(lang string, lines, code []string, comments []bool) map[int][]variant {
	if !paramLangs[lang] {
		return nil
	}
	fns := map[string][]*fn{}
	for i, line := range lines {
		if comments[i] || !strings.Contains(line, "(") {
			continue
		}
		//def f(\n    data,\n    alg="md5",\n):
		whole, last := openedCall(lines, code, comments, i, startsDef(lang, code[i]))
		f, bodyFrom := parseDef(lang, whole)
		if f == nil {
			continue
		}
		f.line = i
		var body []int
		switch {
		case lang == "python":
			body = pyBody(lines, last, indentOf(line))
		case last > i:
			//the body starts on the line that closes the list
			body = braceBody(lines, last, max(len(code[last])-(len(whole)-bodyFrom), 0))
		default:
			body = braceBody(lines, i, bodyFrom)
		}
		for _, j := range body {
			if comments[j] || !strings.Contains(lines[j], "(") {
				continue
			}
			for _, p := range f.params {
				if usesWord(lines[j], p.name) {
					f.uses = append(f.uses, j)
					break
				}
			}
		}
		if len(f.uses) > 0 {
			fns[f.name] = append(fns[f.name], f)
		}
	}
	if len(fns) == 0 {
		return nil
	}
	out := map[int][]variant{}
	put := func(at int, text, note string) {
		for _, v := range out[at] {
			if v.text == text {
				return
			}
		}
		if len(out[at]) < maxVariants {
			out[at] = append(out[at], variant{text, note})
		}
	}
	//defaults: the body as it runs when a call leaves the parameter out
	for _, list := range fns {
		for _, f := range list {
			vals := map[string]string{}
			for _, p := range f.params {
				if p.def != "" {
					vals[p.name] = p.def
				}
			}
			if len(vals) == 0 {
				continue
			}
			for _, j := range f.uses {
				if s := substitute(lines[j], vals); s != lines[j] {
					put(j, s, noteDefault)
				}
			}
		}
	}
	var names []string
	for n := range fns {
		names = append(names, regexp.QuoteMeta(n))
	}
	//a method call on any object counts: only literal algorithm names are put in
	call := regexp.MustCompile(`(?:^|[^\w])(` + strings.Join(names, "|") + `)\s*\(`)
	for i, line := range lines {
		if comments[i] {
			continue
		}
		if !hasAlgLiteral(line) {
			//new_hash(\n    "md5",\n)
			if t := strings.TrimRight(code[i], " \t"); !strings.HasSuffix(t, "(") && !strings.HasSuffix(t, ",") || !call.MatchString(line) {
				continue
			}
			if line, _ = openedCall(lines, code, comments, i, true); !hasAlgLiteral(line) {
				continue
			}
		}
		for _, m := range call.FindAllStringSubmatchIndex(line, -1) {
			name := line[m[2]:m[3]]
			args, ok := callArgs(line[m[1]:])
			if !ok {
				continue
			}
			for _, f := range fns[name] {
				if f.line == i && f.col == m[2] {
					continue
				}
				vals := argValues(lang, f, args)
				if len(vals) == 0 {
					continue
				}
				for _, j := range f.uses {
					if s := substitute(lines[j], vals); s != lines[j] {
						put(i, s, noteArg)
					}
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// startsDef reports a line on which a function definition with an open parameter list can begin
func startsDef(lang, line string) bool {
	t := strings.TrimRight(line, " \t")
	if !strings.HasSuffix(t, "(") && !strings.HasSuffix(t, ",") {
		return false
	}
	switch lang {
	case "python":
		return strings.Contains(line, "def ")
	case "go":
		return strings.Contains(line, "func ")
	}
	return !strings.ContainsAny(t, `"'=`) || strings.Contains(t, "=> ") || lang == "javascript" && strings.Contains(t, "= (")
}

// openedCall is line i joined with the lines up to the one that closes its bracket, and the number of that line;
// line i alone when it is closed there or join is false
func openedCall(lines, code []string, comments []bool, i int, join bool) (string, int) {
	if !join {
		return lines[i], i
	}
	depth := 0
	var quote byte
	var b strings.Builder
	for j := i; j < len(lines) && j <= i+maxArgLines; j++ {
		if comments[j] {
			continue
		}
		l := code[j]
		if j > i {
			l = strings.TrimLeft(l, " \t")
			b.WriteByte(' ')
		}
		b.WriteString(l)
		for k := 0; k < len(l); k++ {
			switch c := l[k]; {
			case quote != 0:
				if c == '\\' {
					k++
				} else if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'' || c == '`':
				quote = c
			case c == '(':
				depth++
			case c == ')':
				depth--
			}
		}
		quote = 0
		if depth <= 0 {
			return b.String(), j
		}
	}
	return lines[i], i
}

// parseDef reads a function definition: its name, parameters and where on the line the body may start
func parseDef(lang, line string) (*fn, int) {
	var name, params string
	col, end := -1, -1
	//cheap checks first: most lines are calls, not definitions
	switch lang {
	case "python":
		if !strings.Contains(line, "def ") {
			return nil, 0
		}
	case "go":
		if !strings.Contains(line, "func ") {
			return nil, 0
		}
	default:
		t := strings.TrimRight(line, " \t")
		if t == "" || (!strings.Contains(t, "{") && !strings.Contains(t, "=>") && t[len(t)-1] != ')') {
			return nil, 0
		}
	}
	switch lang {
	case "python":
		if m := pyDef.FindStringSubmatchIndex(line); m != nil {
			name, params, col, end = line[m[4]:m[5]], line[m[6]:m[7]], m[4], m[1]
		}
	case "go":
		if m := goDef.FindStringSubmatchIndex(line); m != nil {
			name, params, col, end = line[m[2]:m[3]], line[m[4]:m[5]], m[2], m[1]
		}
	default:
		if lang == "javascript" {
			for _, re := range jsDef {
				if m := re.FindStringSubmatchIndex(line); m != nil && !cWord[line[m[2]:m[3]]] {
					name, params, col, end = line[m[2]:m[3]], line[m[4]:m[5]], m[2], m[5]+1
					break
				}
			}
			break
		}
		m := cDef.FindStringSubmatchIndex(line)
		if m == nil {
			break
		}
		types := strings.Fields(line[m[2]:m[3]])
		if cWord[types[0]] || cWord[line[m[4]:m[5]]] {
			break
		}
		name, params, col, end = line[m[4]:m[5]], line[m[6]:m[7]], m[4], m[7]+1
	}
	if name == "" {
		return nil, 0
	}
	f := &fn{name: name, col: col}
	for _, piece := range splitTop(params) {
		piece = strings.TrimSpace(piece)
		if piece == "" {
			continue
		}
		p, ok := parseParam(lang, piece)
		if !ok {
			return nil, 0
		}
		if lang == "python" && len(f.params) == 0 && (p.name == "self" || p.name == "cls") {
			continue
		}
		f.params = append(f.params, p)
		if p.def == "" {
			f.req = len(f.params)
		}
	}
	return f, end
}

// parseParam reads one parameter; ok is false when the piece does not look like one (a call's argument)
func parseParam(lang, piece string) (param, bool) {
	def := ""
	if k := topEquals(piece); k >= 0 {
		def = strings.TrimSpace(piece[k+1:])
		piece = strings.TrimSpace(piece[:k])
		if m := literalRe.FindStringSubmatch(def); m != nil && algValue.MatchString(m[2]) {
			//kept as written
		} else if refRe.MatchString(def) && algValue.MatchString(def[strings.LastIndex(def, ".")+1:]) && (lang == "python" || lang == "javascript") {
			//a function as the default: payload_mode=hashlib.sha1
		} else {
			def = ""
		}
	}
	piece = strings.TrimLeft(piece, "*.& ")
	if strings.ContainsAny(piece, `"'`+"`") {
		return param{}, false
	}
	switch {
	case lang == "python" || lang == "javascript":
		if k := strings.IndexAny(piece, ":?"); k >= 0 {
			piece = piece[:k]
		}
		words := identRe.FindAllString(piece, -1)
		if len(words) == 0 {
			return param{}, false
		}
		//TypeScript constructor parameters: private readonly alg: string
		return param{words[len(words)-1], def}, true
	case lang == "go":
		words := identRe.FindAllString(piece, -1)
		if len(words) == 0 {
			return param{}, false
		}
		return param{words[0], def}, true
	}
	//Kotlin: alg: String
	if k := strings.Index(piece, ":"); k > 0 && !strings.Contains(piece, "::") {
		words := identRe.FindAllString(piece[:k], -1)
		if len(words) == 0 {
			return param{}, false
		}
		return param{words[len(words)-1], def}, true
	}
	//Java, C#, C: a type and a name
	if strings.ContainsAny(piece, `"'()`) {
		return param{}, false
	}
	words := identRe.FindAllString(piece, -1)
	if len(words) < 2 {
		return param{}, false
	}
	return param{words[len(words)-1], def}, true
}

// pyBody lists the lines indented below a def
func pyBody(lines []string, i, indent int) []int {
	var out []int
	for j := i + 1; j < len(lines) && j <= i+maxBodyLines; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" {
			continue
		}
		if indentOf(lines[j]) <= indent {
			break
		}
		out = append(out, j)
	}
	return out
}

// braceBody lists the lines of the block that opens after the parameters (the rest of the def line counts)
func braceBody(lines []string, i, from int) []int {
	depth, opened := 0, false
	var out []int
	for j := i; j < len(lines) && j <= i+maxBodyLines; j++ {
		s := lines[j]
		if j == i {
			s = s[min(from, len(s)):]
		}
		if !opened && j > i+2 {
			return nil
		}
		if !opened && strings.HasPrefix(strings.TrimSpace(s), ";") {
			return nil
		}
		for _, c := range s {
			switch c {
			case '{':
				depth++
				opened = true
			case '}':
				depth--
			}
		}
		if opened {
			out = append(out, j)
		}
		if opened && depth <= 0 {
			break
		}
	}
	if !opened {
		return nil
	}
	return out
}

// callArgs splits the arguments of a call whose ( was just read; ok is false when it does not close on the line
func callArgs(rest string) ([]string, bool) {
	depth := 1
	var quote rune
	for k, c := range rest {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth == 0 {
				var out []string
				for _, a := range splitTop(rest[:k]) {
					if a = strings.TrimSpace(a); a != "" {
						out = append(out, a)
					}
				}
				return out, true
			}
		}
	}
	return nil, false
}

// argValues maps the parameters of f to the algorithm names a call passes for them
func argValues(lang string, f *fn, args []string) map[string]string {
	if len(args) < f.req || len(args) > len(f.params) {
		return nil
	}
	vals := map[string]string{}
	for k, a := range args {
		p := f.params[k].name
		if lang == "python" {
			if m := kwArgRe.FindStringSubmatch(a); m != nil {
				p, a = m[1], strings.TrimSpace(m[2])
				if !hasParam(f, p) {
					continue
				}
			}
		}
		//a function passed by name (hashlib.md5) is matched on the call line itself
		if m := literalRe.FindStringSubmatch(a); m != nil && algValue.MatchString(m[2]) {
			vals[p] = a
		}
	}
	//parameters the call leaves out keep their default, which is matched at the body line already
	return vals
}

var quoted = regexp.MustCompile(`["']([A-Za-z0-9/_.\-]{2,40})["']`)

// hasAlgLiteral reports a line with a quoted name that may be an algorithm, the only arguments followed
func hasAlgLiteral(line string) bool {
	if !strings.ContainsAny(line, `"'`) {
		return false
	}
	for _, m := range quoted.FindAllStringSubmatch(line, -1) {
		if algValue.MatchString(m[1]) {
			return true
		}
	}
	return false
}

func hasParam(f *fn, name string) bool {
	for _, p := range f.params {
		if p.name == name {
			return true
		}
	}
	return false
}

// substitute puts the values in place of the parameter names, leaving keyword arguments (alg=...) alone
func substitute(line string, vals map[string]string) string {
	var b strings.Builder
	last := 0
	for _, m := range identRe.FindAllStringIndex(line, -1) {
		v, ok := vals[line[m[0]:m[1]]]
		if !ok || (m[0] > 0 && line[m[0]-1] == '.') {
			continue
		}
		rest := strings.TrimLeft(line[m[1]:], " \t")
		if strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") {
			continue
		}
		b.WriteString(line[last:m[0]])
		b.WriteString(v)
		last = m[1]
	}
	if last == 0 {
		return line
	}
	b.WriteString(line[last:])
	return b.String()
}

func usesWord(line, word string) bool {
	for k := strings.Index(line, word); k >= 0; {
		end := k + len(word)
		if (k == 0 || !isWordByte(line[k-1])) && (end == len(line) || !isWordByte(line[end])) {
			return true
		}
		next := strings.Index(line[k+1:], word)
		if next < 0 {
			break
		}
		k += next + 1
	}
	return false
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// splitTop splits at commas outside brackets and quotes
func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote rune
	for k, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{' || c == '<':
			depth++
		case c == ')' || c == ']' || c == '}' || c == '>':
			depth--
		case c == ',' && depth == 0:
			out = append(out, s[start:k])
			start = k + 1
		}
	}
	return append(out, s[start:])
}

// topEquals is the index of a default's = outside brackets and quotes, -1 when there is none
func topEquals(s string) int {
	depth := 0
	var quote rune
	for k, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(' || c == '[' || c == '{' || c == '<':
			depth++
		case c == ')' || c == ']' || c == '}' || c == '>':
			depth--
		case c == '=' && depth == 0:
			if k+1 < len(s) && (s[k+1] == '=' || s[k+1] == '>') {
				return -1
			}
			return k
		}
	}
	return -1
}
