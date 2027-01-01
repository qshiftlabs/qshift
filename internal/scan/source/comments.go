package source

import (
	"regexp"
	"strings"
)

// blockScanner follows /* */ comments through the lines of a file. A wrong start hides everything up to the next
// */ from the rules, so /* in a string, a regular expression or a line comment ("/api/*", // see src/*) must not
// start one.
type blockScanner struct {
	lang string
	//lastClose is the last line with */; a comment that opens after it is none
	lastClose int
	inBlock   bool
	//depth counts the open comments of a language where they nest (Rust, Swift, Kotlin, Scala)
	nested bool
	depth  int
	//raw is the end of a string that goes over several lines: `, """, )" or "#; escapes says that \ hides a quote in
	//it, doubled that "" does
	raw     string
	escapes bool
	doubled bool
	lines   []string
	//last line with each of those ends
	lastEnd map[string]int
	//heredoc is the word that ends a PHP or Terraform text block
	heredoc string
	//cut are the places of comments on the last line read
	cut []span
}

func newBlockScanner(lang string, lines []string) *blockScanner {
	s := &blockScanner{lang: lang, lastClose: -1, lines: lines, lastEnd: map[string]int{}}
	for i, l := range lines {
		if strings.Contains(l, "*/") {
			s.lastClose = i
		}
	}
	if nestedComments[lang] && s.lastClose >= 0 {
		//only when all of them close: a count that is wrong would hide the rest of the file
		try := &blockScanner{lang: lang, lastClose: s.lastClose, lines: lines, lastEnd: s.lastEnd, nested: true}
		for i, l := range lines {
			try.line(i, strings.TrimSpace(l))
		}
		s.nested = !try.inBlock
	}
	return s
}

// nestedComments are the languages where /* in a comment opens another one
var nestedComments = map[string]bool{"rust": true, "swift": true, kotlinComments: true}

// blockEnd is the place behind the comment that t is in from k on, or -1 when it goes on
func (s *blockScanner) blockEnd(t string, k int) int {
	if !s.nested {
		if end := strings.Index(t[k:], "*/"); end >= 0 {
			return k + end + 2
		}
		return -1
	}
	for ; k+1 < len(t); k++ {
		switch t[k : k+2] {
		case "/*":
			s.depth++
			k++
		case "*/":
			s.depth--
			k++
			if s.depth <= 0 {
				return k + 1
			}
		}
	}
	return -1
}

// open starts a string over several lines, when its end is further down; a stray quote is none
func (s *blockScanner) open(i int, end string, escapes, doubled bool) {
	last, ok := s.lastEnd[end]
	if !ok {
		last = -1
		for k, l := range s.lines {
			if strings.Contains(l, end) {
				last = k
			}
		}
		s.lastEnd[end] = last
	}
	if last > i {
		s.raw, s.escapes, s.doubled = end, escapes, doubled
	}
}

// rawEnd is the place behind the string over several lines that t is in from k on, or -1 when it goes on
func (s *blockScanner) rawEnd(t string, k int) int {
	for ; k < len(t); k++ {
		switch {
		case s.escapes && t[k] == '\\':
			k++
		case strings.HasPrefix(t[k:], s.raw):
			if s.doubled && k+1 < len(t) && t[k+1] == '"' {
				k++
				continue
			}
			return k + len(s.raw)
		}
	}
	return -1
}

// line reads line i and reports whether it holds nothing but block comment
func (s *blockScanner) line(i int, t string) bool {
	s.cut = s.cut[:0]
	if s.heredoc != "" {
		if rest, ok := strings.CutPrefix(t, s.heredoc); ok && (rest == "" || !isWordByte(rest[0])) {
			s.heredoc = ""
		}
		return false
	}
	comment, code := s.inBlock, false
	//once one is not closed on this line, no later one is
	noClose, noQuote := false, false
	for k := 0; k < len(t); {
		if s.inBlock {
			end := s.blockEnd(t, k)
			if end < 0 {
				s.cut = append(s.cut, span{k, len(t)})
				return !code
			}
			s.inBlock = false
			s.cut = append(s.cut, span{k, end})
			k = end
			continue
		}
		if s.raw != "" {
			code = true
			end := s.rawEnd(t, k)
			if end < 0 {
				return false
			}
			k, s.raw = end, ""
			continue
		}
		c := t[k]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			k++
		case strings.HasPrefix(t[k:], "/*"):
			end := -1
			if !noClose {
				s.depth = 1
				end = s.blockEnd(t, k+2)
				noClose = end < 0
			}
			if end >= 0 {
				comment = true
				s.cut = append(s.cut, span{k, end})
				k = end
				continue
			}
			if i >= s.lastClose || !opensHere(t, k) {
				//never closed, or a path in text (src/*): no comment
				code = true
				k += 2
				continue
			}
			s.inBlock = true
			s.cut = append(s.cut, span{k, len(t)})
			return !code
		case strings.HasPrefix(t[k:], "//") && !(k > 0 && t[k-1] == ':'),
			c == '#' && !strings.HasPrefix(t[k:], "#[") && (s.lang == "php" || s.lang == "terraform" || s.lang == bicepComments):
			//a line comment ends the line; before it there was only comment when no code came
			s.cut = append(s.cut, span{k, len(t)})
			return comment && !code
		case s.lang == "php" && strings.HasPrefix(t[k:], "<<<"), s.lang == "terraform" && strings.HasPrefix(t[k:], "<<"):
			if m := heredocStart.FindStringSubmatch(t[k:]); m != nil {
				s.heredoc = m[1]
				return false
			}
			code = true
			k += 2
		case (s.lang == "javascript" || s.lang == "swift") && c == '/' && regexStart(t[:k]):
			code = true
			k = regexEnd(t, k)
		case c == '"' || c == '\'' || c == '`':
			code = true
			if c == '\'' && noQuote {
				k++
				continue
			}
			next := s.quoted(i, t, k)
			//a lifetime in Rust says nothing about the next '
			noQuote = noQuote || c == '\'' && next == k+1 && s.lang != "rust"
			k = next
		default:
			code = true
			k++
		}
	}
	return comment && !code
}

// heredocStart is the start of a text block: <<<EOT, <<<'SQL', <<-EOF
var heredocStart = regexp.MustCompile(`^<<[<~-]?\s*["']?([A-Za-z_]\w*)["']?\s*$`)

// opensHere reports whether /* at k can start a comment over several lines: at the start, or behind a space or a
// bracket. In src/* and /api/* it is the end of a path.
func opensHere(t string, k int) bool {
	return k == 0 || strings.IndexByte(" \t;{}(),[]=:", t[k-1]) >= 0
}

// quoted returns the place after the string that starts at k. One that does not end on this line is the rest of the
// line, and goes on over the next lines when the language has such strings.
func (s *blockScanner) quoted(i int, t string, k int) int {
	q := t[k]
	//strings with an end of their own
	end, width := "", 1
	switch triple := strings.Repeat(string(q), 3); {
	case s.lang == "c" && q == '"' && k > 0 && t[k-1] == 'R':
		if m := cppRaw.FindStringSubmatch(t[k:]); m != nil {
			end, width = ")"+m[1]+`"`, len(m[0])
		}
	case q == '"' && (s.lang == "rust" || s.lang == "swift"):
		h := 0
		for h < k && t[k-1-h] == '#' {
			h++
		}
		marks := strings.Repeat("#", h)
		if s.lang == "rust" && h < k && t[k-1-h] == 'r' {
			end = `"` + marks
		} else if s.lang == "swift" && strings.HasPrefix(t[k:], triple) {
			end, width = triple+marks, 3
		} else if s.lang == "swift" && h > 0 {
			end = `"` + marks
		}
	case s.lang == "csharp" && q == '"' && k > 0 && (t[k-1] == '@' || k > 1 && t[k-1] == '$' && t[k-2] == '@'):
		//@"""a"" b": a verbatim string that starts with a quote
	case strings.HasPrefix(t[k:], triple) && (q == '"' && !noTriple[s.lang] || q == '\'' && (s.lang == "dart" || s.lang == jenkinsComments)):
		end, width = triple, 3
	}
	if end != "" {
		from := min(k+width, len(t))
		if n := strings.Index(t[from:], end); n >= 0 {
			return from + n + len(end)
		}
		s.open(i, end, false, false)
		return len(t)
	}
	if q == '\'' && s.lang == "rust" {
		//a character ('"', '\n'), else a lifetime
		from := k + 2
		if k+1 < len(t) && t[k+1] == '\\' {
			//'\'' too
			from = k + 3
		}
		for j := from; j < min(len(t), k+12); j++ {
			if t[j] == '\'' && (j <= k+5 || t[k+1] == '\\') {
				return j + 1
			}
		}
		return k + 1
	}
	//no escapes in Go raw strings and C# verbatim strings
	verbatim := q == '`' && s.lang == "go" || q == '"' && s.lang == "csharp" && k > 0 && (t[k-1] == '@' || k > 1 && t[k-2] == '@')
	for j := k + 1; j < len(t); j++ {
		switch {
		case t[j] == '\\' && !verbatim:
			j++
		case t[j] == q && verbatim && q == '"' && j+1 < len(t) && t[j+1] == q:
			j++
		case t[j] == q:
			return j + 1
		}
	}
	switch {
	case q == '`' && (s.lang == "go" || s.lang == "javascript"):
		s.open(i, "`", !verbatim, false)
	case q == '"' && verbatim:
		s.open(i, `"`, false, true)
	case q == '"' && s.lang == "rust", s.lang == "php" && q != '`' && stringStart.MatchString(t[:k]):
		s.open(i, string(q), true, false)
	case q == '\'':
		//an apostrophe: text in markup
		return k + 1
	}
	return len(t)
}

var (
	//R"sql(
	cppRaw = regexp.MustCompile(`^"([^()\\\s]{0,16})\(`)
	//what stands before a string and not before a quote in text
	stringStart = regexp.MustCompile(`(?:^|[=(,.\[>?:]|\b(?:return|echo|print))\s*$`)
	//languages without """ strings
	noTriple = map[string]bool{"javascript": true, "php": true, "go": true, "c": true, "rust": true}
)

// regexStart reports whether a / after this code starts a regular expression and is no division
func regexStart(before string) bool {
	b := strings.TrimRight(before, " \t")
	if b == "" {
		return true
	}
	for _, w := range []string{"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new"} {
		if rest, ok := strings.CutSuffix(b, w); ok && (rest == "" || !isWordByte(rest[len(rest)-1]) && rest[len(rest)-1] != '.') {
			return true
		}
	}
	return strings.IndexByte("(,=:[!&|?{};+-*%~^>", b[len(b)-1]) >= 0
}

// maxRegex is the longest regular expression looked for
const maxRegex = 500

// regexEnd returns the place after the regular expression that starts at k, or after the / when it does not end here
func regexEnd(t string, k int) int {
	class := false
	for j := k + 1; j < min(len(t), k+maxRegex); j++ {
		switch t[j] {
		case '\\':
			j++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return j + 1
			}
		}
	}
	return k + 1
}

// hashComments are the languages whose comments run from # (Lua: --, Erlang: %) to the end of the line
var hashComments = map[string]string{"python": "#", "ruby": "#", ShellLanguage: "#", ConfLanguage: "#", K8sLanguage: "#",
	elixirComments: "#", "lua": "--", "erlang": "%"}

// tailComment is the place where the comment at the end of a line starts, or -1. The mark counts outside quotes and
// behind a space (Python: anywhere outside quotes).
func tailComment(lang, line string) int {
	mark := hashComments[lang]
	if mark == "" || !strings.Contains(line, mark) {
		return -1
	}
	noQuote := false
	for k := 0; k < len(line); k++ {
		switch c := line[k]; {
		case c == '\\':
			k++
		case c == '\'' && noQuote:
		case c == '"' || c == '\'' || c == '`':
			end := -1
			for j := k + 1; j < len(line); j++ {
				if line[j] == '\\' {
					j++
				} else if line[j] == c {
					end = j
					break
				}
			}
			if end >= 0 {
				k = end
			} else if c != '\'' {
				//a string that goes on over the next line
				return -1
			} else {
				noQuote = true
			}
		case strings.HasPrefix(line[k:], mark) && (k == 0 || lang == "python" || line[k-1] == ' ' || line[k-1] == '\t'):
			return k
		}
	}
	return -1
}

// evenQuotes reports a comment that cannot hold the end of a longer string: "b""" or b" or ]]
func evenQuotes(tail string) bool {
	for _, p := range []string{`"""`, "'''", "`", "]]", "]="} {
		if strings.Contains(tail, p) {
			return false
		}
	}
	return strings.Count(tail, `"`)%2 == 0 && strings.Count(tail, "'")%2 == 0
}

// surely reports that the rest of a line, cut from k on, is a comment beyond doubt: nothing before it can be a string
// that goes on, a template or markup
func surely(line, before string) bool {
	if strings.ContainsAny(before, "`\\") || strings.Contains(line, "<?") || strings.Contains(line, "?>") || strings.Contains(line, "</") {
		return false
	}
	for _, p := range []string{`R"`, `#"`, `@"`, `$"`, `%`, "[[", "[="} {
		if strings.Contains(before, p) {
			return false
		}
	}
	one, two := strings.Count(before, "'"), strings.Count(before, `"`)
	return one == 0 && two%2 == 0 || two == 0 && one%2 == 0
}

// splitComments marks the lines that are whole comments and gives the lines as the rules see them: without comments,
// so that a note (//TODO: X25519MLKEM768) is no setting. Columns stay as they are. see is what patterns are looked for
// in: the same text where a comment is one beyond doubt, else the whole line.
func splitComments(lang string, lines []string) (comments []bool, code, see []string) {
	code = make([]string, len(lines))
	see = append(see, lines...)
	comments = readComments(lang, lines, func(i int, cut []span) {
		b := []byte(lines[i])
		shift := indentOf(lines[i])
		for _, c := range cut {
			for k := c.from + shift; k < min(c.to+shift, len(b)); k++ {
				b[k] = ' '
			}
		}
		code[i] = strings.TrimRight(string(b), " \t\r")
		if len(cut) == 1 && cut[0].from > 0 && surely(lines[i], lines[i][:cut[0].from+shift]) {
			see[i] = code[i]
		}
	})
	for i, l := range lines {
		switch {
		case comments[i]:
			code[i], see[i] = "", ""
		case code[i] == "":
			code[i] = l
			if k := tailComment(lang, l); k >= 0 {
				code[i] = strings.TrimRight(l[:k], " \t")
				//${x%% #*}, / #/, and the end of a string that began further up
				if !strings.ContainsAny(l[:k], "${}/") && evenQuotes(l[k:]) && surely(l, l[:k]) {
					see[i] = code[i]
				}
			}
		}
	}
	return comments, code, see
}
