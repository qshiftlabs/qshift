package source

import (
	"bytes"
	"regexp"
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
//	receiver the lines that use the variable a new object is put in
//	object   the innermost {...} of a JSON file around the match
func scopeText(kind string, lines []string, i, col int) string {
	switch kind {
	case "section":
		end := i + 1
		for end < len(lines) && end < i+maxScope && !strings.HasPrefix(strings.TrimSpace(lines[end]), "[") {
			end++
		}
		return withoutComments(lines[i:end])
	case "receiver":
		return receiverLines(lines, i)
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

// scopedMatch is the place of the first match on the text of line i whose own setting does not cancel it, or -1. A
// JSON file on one line has many.
func scopedMatch(r *rules.Rule, lines []string, text string, i, col int) int {
	for n := 0; n < maxScope; n++ {
		if !r.ScopeCancelled(scopeText(r.Match.Scope, lines, i, col)) {
			return col
		}
		if r.Match.Scope != "object" || text != lines[i] || col+1 >= len(text) {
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

// receiverLines gives the line and every line that uses the variable it sets; the whole file when it sets none
func receiverLines(lines []string, i int) string {
	m := receiverName.FindStringSubmatch(lines[i])
	if m == nil {
		return strings.Join(lines, "\n")
	}
	use := regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\b`)
	var b strings.Builder
	for _, l := range lines {
		if use.MatchString(l) {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// yamlDocument is the document of a manifest that line i is in
func yamlDocument(lines []string, i int) string {
	from, to := i, i+1
	for from > 0 && !strings.HasPrefix(lines[from], "---") {
		from--
	}
	for to < len(lines) && !strings.HasPrefix(lines[to], "---") {
		to++
	}
	return strings.Join(lines[from:to], "\n")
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

// objectAround joins the lines around the match and cuts out the object it is in, without the objects inside it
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
	depth, from := 0, 0
	for k := min(at, len(text)) - 1; k >= 0; k-- {
		if text[k] == '}' {
			depth++
		} else if text[k] == '{' {
			if depth == 0 {
				from = k + 1
				break
			}
			depth--
		}
	}
	var b strings.Builder
	depth = 0
	for k := from; k < len(text); k++ {
		switch text[k] {
		case '{':
			depth++
			continue
		case '}':
			if depth == 0 {
				return b.String()
			}
			depth--
			continue
		}
		if depth == 0 {
			b.WriteByte(text[k])
		}
	}
	return b.String()
}
