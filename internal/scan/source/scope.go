package source

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
)

// maxScope is how many lines around a match can belong to the same setting
const maxScope = 200

// scopeText is the part of a file that a match belongs to, for rules with match.not_in_scope: one good entry of a
// file says nothing about the others.
//
//	section  the [Peer] block of an INI file, up to the next [
//	yaml     a key with its list or the lines indented below it
//	object   the innermost {...} of a JSON file around the match
func scopeText(kind string, lines []string, i, col int) string {
	switch kind {
	case "section":
		end := i + 1
		for end < len(lines) && end < i+maxScope && !strings.HasPrefix(strings.TrimSpace(lines[end]), "[") {
			end++
		}
		return withoutComments(lines[i:end])
	case "yaml":
		//an item of a list belongs with its key and the other items
		if t := strings.TrimSpace(lines[i]); strings.HasPrefix(t, "- ") && !strings.Contains(t, ":") {
			n := indentOf(lines[i])
			for k := i - 1; k >= 0 && k > i-maxScope; k-- {
				u := strings.TrimSpace(lines[k])
				if u == "" || strings.HasPrefix(u, "#") || indentOf(lines[k]) > n || indentOf(lines[k]) == n && strings.HasPrefix(u, "- ") {
					continue
				}
				i = k
				break
			}
		}
		depth := yamlIndent(lines[i])
		end := i + 1
		for end < len(lines) && end < i+maxScope {
			t := strings.TrimSpace(lines[end])
			n := indentOf(lines[end])
			if t != "" && !strings.HasPrefix(t, "#") && n <= depth && !(n == depth && strings.HasPrefix(t, "- ")) {
				break
			}
			end++
		}
		return withoutComments(lines[i:end])
	case "object":
		return objectAround(lines, i, col)
	}
	return strings.Join(lines, "\n")
}

// scopes answers questions about the surroundings of a match, each worked out once per file
type scopes struct {
	lines     []string
	receivers map[string]string
	//lines each name is on, and the whole text
	words map[string][]int
	whole string
	//first line of the document each line is in, and the rules with a word of theirs in it
	docOf []int
	inDoc map[string]bool
}

// match is the place of the first match on the text of line i whose own setting does not cancel it, or -1. A JSON
// file on one line has many.
func (sc *scopes) match(r *rules.Rule, text string, i, col int) int {
	for n := 0; n < maxScope; n++ {
		scope := ""
		if r.Match.Scope == "receiver" {
			scope = sc.receiver(i)
		} else {
			scope = scopeText(r.Match.Scope, sc.lines, i, col)
		}
		if !r.ScopeCancelled(scope) {
			return col
		}
		if r.Match.Scope != "object" || col+1 >= len(text) {
			return -1
		}
		next := r.MatchLine(text[col+1:])
		if next < 0 {
			return -1
		}
		col += 1 + next
	}
	return -1
}

var receiverName = regexp.MustCompile(`([A-Za-z_]\w*)\s*=\s*new\b`)

// receiver gives the lines that use the variable line i puts a new object in; the whole file when it sets none or
// hands it to another method, which can do the rest
func (sc *scopes) receiver(i int) string {
	name := ""
	if m := receiverName.FindStringSubmatch(sc.lines[i]); m != nil {
		name = m[1]
	}
	if t, ok := sc.receivers[name]; ok {
		return t
	}
	text := ""
	handed := name == ""
	if name != "" {
		if sc.words == nil {
			sc.words = map[string][]int{}
			for k, l := range sc.lines {
				for _, w := range identRe.FindAllString(l, -1) {
					if at := sc.words[w]; len(at) == 0 || at[len(at)-1] != k {
						sc.words[w] = append(at, k)
					}
				}
			}
		}
		//setup(e): a method of this class can do the rest, new Properties(e) cannot
		passed := regexp.MustCompile(`(?:^|[;{}])\s*(?:this\.)?[a-z]\w*\((?:[^()]*,)?\s*` + name + `\s*[,)]`)
		var b strings.Builder
		for _, k := range sc.words[name] {
			b.WriteString(sc.lines[k] + "\n")
			handed = handed || passed.MatchString(sc.lines[k])
		}
		text = b.String()
	}
	if handed {
		if sc.whole == "" {
			sc.whole = strings.Join(sc.lines, "\n")
		}
		text = sc.whole
	}
	if sc.receivers == nil {
		sc.receivers = map[string]string{}
	}
	sc.receivers[name] = text
	return text
}

// inDocument reports whether the YAML document of line i holds one of the NotInDocument strings of the rule
func (sc *scopes) inDocument(r *rules.Rule, i int) bool {
	if sc.docOf == nil {
		sc.docOf = make([]int, len(sc.lines))
		sc.inDoc = map[string]bool{}
		start := 0
		for k, l := range sc.lines {
			if strings.HasPrefix(l, "---") {
				start = k
			}
			sc.docOf[k] = start
		}
	}
	key := r.ID + " " + strconv.Itoa(sc.docOf[i])
	if in, ok := sc.inDoc[key]; ok {
		return in
	}
	in := false
	for k := sc.docOf[i]; k < len(sc.lines) && sc.docOf[k] == sc.docOf[i]; k++ {
		for _, w := range r.Match.NotInDocument {
			in = in || strings.Contains(sc.lines[k], w)
		}
	}
	sc.inDoc[key] = in
	return in
}

// configMapFile is a server configuration kept as text in a manifest: nginx.conf: |
var configMapFile = regexp.MustCompile(`^\s+["']?([\w.-]+\.(?:conf|cfg|cnf|ini))["']?\s*:\s*[|>][+-]?\d?\s*$`)

// scanConfigMap reads those files with the rules for configurations; lines are those of the manifest
func scanConfigMap(rel string, content []byte, rs []*rules.Rule) []model.Finding {
	if !bytes.Contains(content, []byte("ConfigMap")) {
		return nil
	}
	lines := SplitLines(content)
	var out []model.Finding
	for i := 0; i < len(lines); i++ {
		m := configMapFile.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		depth, end := indentOf(lines[i]), i+1
		for end < len(lines) && (strings.TrimSpace(lines[end]) == "" || indentOf(lines[end]) > depth) {
			end++
		}
		for _, f := range ScanFile(m[1], ConfLanguage, []byte(strings.Join(lines[i+1:end], "\n")), rs) {
			f.Location.Path, f.Location.Line = rel, f.Location.Line+i+1
			out = append(out, f)
		}
		i = end - 1
	}
	return out
}

// yamlIndent is the indentation of the key on a line, behind the dashes of a list item
func yamlIndent(line string) int {
	n := indentOf(line)
	for strings.HasPrefix(line[n:], "- ") {
		n += 2
		n += indentOf(line[n:])
	}
	return n
}

func withoutComments(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if k := strings.Index(l, " #"); k >= 0 {
			l = l[:k]
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

// maxObject is how far before and after a match its JSON object is looked for
const maxObject = 1 << 16

// objectAround joins the lines around the match and cuts out the object it is in, without the objects inside it and
// without blanks outside strings
func objectAround(lines []string, i, col int) string {
	first := max(i-maxScope, 0)
	at := min(max(col, 0), len(lines[i]))
	for _, l := range lines[first:i] {
		at += len(l) + 1
	}
	text := strings.Join(lines[first:min(i+maxScope, len(lines))], "\n")
	//a match can begin with the bracket in front of its key
	if at < len(text) && text[at] == '{' {
		at++
	}
	if at > maxObject {
		from := at - maxObject
		if k := strings.Index(text[from:at], `{"`); k >= 0 {
			from += k
		}
		text, at = text[from:], at-from
	}
	text = text[:min(len(text), at+maxObject)]
	//the objects open at the match, by the place behind their bracket
	var open []int
	k := 0
	for ; k < at; k++ {
		switch text[k] {
		case '"':
			k = jsonStringEnd(text, k)
		case '{':
			open = append(open, k+1)
		case '}':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
	}
	from := 0
	if len(open) > 0 {
		from = open[len(open)-1]
	}
	var b strings.Builder
	depth := 0
	for k = from; k < len(text); k++ {
		switch c := text[k]; {
		case c == '"':
			end := jsonStringEnd(text, k)
			if depth == 0 {
				b.WriteString(text[k:min(end+1, len(text))])
			}
			k = end
		case c == '{':
			depth++
		case c == '}':
			if depth == 0 {
				return b.String()
			}
			depth--
		case depth == 0 && c != ' ' && c != '\t' && c != '\r':
			b.WriteByte(c)
		}
	}
	return b.String()
}

// jsonStringEnd is the place of the quote that closes the string at k; a string ends with its line
func jsonStringEnd(text string, k int) int {
	for j := k + 1; j < len(text); j++ {
		switch text[j] {
		case '\\':
			j++
		case '"', '\n':
			return j
		}
	}
	return len(text)
}
