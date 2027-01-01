package deps

import (
	"regexp"
	"strings"

	"github.com/qshiftlabs/qshift/internal/scan/source"
)

// tomlEntry is one "key = value" of a TOML file, read line by line so every value keeps its line number.
// It covers what manifests and lock files use: tables, arrays of tables, strings, inline tables and
// arrays of strings over several lines. It is not a full TOML parser.
type tomlEntry struct {
	table     string // header of the current table, e.g. "dependencies" or "target.'cfg(unix)'.dependencies"
	tableLine int    // line of that header
	block     int    // counts [[array]] headers, so the keys of one [[package]] share a block
	key       string
	value     string // raw value text; arrays over several lines are joined with spaces
	line      int
	strs      []tomlString
}

// tomlString is a quoted string inside a value and the line it is on.
type tomlString struct {
	text string
	line int
}

var tomlStringRe = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'([^']*)'`)

func parseTOML(content []byte) []tomlEntry {
	var out []tomlEntry
	table, tableLine, block := "", 0, 0
	lines := splitLines(content)
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(stripTOMLComment(lines[i]))
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "[[") && strings.HasSuffix(t, "]]") {
			table, tableLine = strings.TrimSpace(t[2:len(t)-2]), i+1
			block++
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && indexOutsideQuotes(t, '=') < 0 {
			table, tableLine = strings.TrimSpace(t[1:len(t)-1]), i+1
			continue
		}
		eq := indexOutsideQuotes(t, '=')
		if eq < 0 {
			continue
		}
		e := tomlEntry{table: table, tableLine: tableLine, block: block, key: unquoteKey(strings.TrimSpace(t[:eq])), line: i + 1}
		value := strings.TrimSpace(t[eq+1:])
		//a text over several lines is no list, whatever brackets it has
		if q := tripleQuote(value); q != "" {
			for !strings.Contains(value[3:], q) && i+1 < len(lines) {
				i++
				value += "\n" + lines[i]
			}
			e.value = value
			out = append(out, e)
			continue
		}
		e.strs = stringsOn(value, i+1)
		//arrays and inline tables that go on over the next lines
		open := bracketDepth(value)
		for open > 0 && i+1 < len(lines) {
			i++
			more := strings.TrimSpace(stripTOMLComment(lines[i]))
			value += " " + more
			e.strs = append(e.strs, stringsOn(more, i+1)...)
			open += bracketDepth(more)
		}
		e.value = value
		out = append(out, e)
	}
	return out
}

func tripleQuote(v string) string {
	for _, q := range []string{`"""`, `'''`} {
		if strings.HasPrefix(v, q) {
			return q
		}
	}
	return ""
}

func stringsOn(s string, line int) []tomlString {
	var out []tomlString
	for _, m := range tomlStringRe.FindAllStringSubmatch(s, -1) {
		text := m[1]
		if m[0][0] == '\'' {
			text = m[2]
		}
		out = append(out, tomlString{text: text, line: line})
	}
	return out
}

// str returns the value when it is a single quoted string
func (e tomlEntry) str() (string, bool) {
	v := e.value
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && len(e.strs) == 1 {
		return e.strs[0].text, true
	}
	return "", false
}

// inlineField reads "field = value" from an inline table value, quoted or bare (true, false)
func (e tomlEntry) inlineField(field string) (string, bool) {
	all := e.inlineFields(field)
	if len(all) == 0 {
		return "", false
	}
	return all[0], true
}

func (e tomlEntry) inlineFields(field string) []string {
	re := regexp.MustCompile(`(?:^|[{,\s])` + regexp.QuoteMeta(field) + `\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|\[[^\]]*\]|[A-Za-z0-9_.+-]+)`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(e.value, -1) {
		out = append(out, strings.Trim(m[1], `"'`))
	}
	return out
}

func stripTOMLComment(s string) string {
	if i := indexOutsideQuotes(s, '#'); i >= 0 {
		return s[:i]
	}
	return s
}

func indexOutsideQuotes(s string, c byte) int {
	var q byte
	for i := 0; i < len(s); i++ {
		switch {
		case q != 0:
			if s[i] == '\\' && q == '"' {
				i++
			} else if s[i] == q {
				q = 0
			}
		case s[i] == '"' || s[i] == '\'':
			q = s[i]
		case s[i] == c:
			return i
		}
	}
	return -1
}

// bracketDepth counts [ and { minus ] and } outside quoted strings
func bracketDepth(s string) int {
	n := 0
	var q byte
	for i := 0; i < len(s); i++ {
		switch {
		case q != 0:
			if s[i] == '\\' && q == '"' {
				i++
			} else if s[i] == q {
				q = 0
			}
		case s[i] == '"' || s[i] == '\'':
			q = s[i]
		case s[i] == '[' || s[i] == '{':
			n++
		case s[i] == ']' || s[i] == '}':
			n--
		}
	}
	return n
}

func unquoteKey(k string) string {
	return strings.Trim(k, `"'`)
}

func splitLines(content []byte) []string {
	return source.SplitLines(content)
}
