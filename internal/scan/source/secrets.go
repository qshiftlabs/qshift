package source

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Passwords and keys on a line of a config file or a shell command, which can also hold the setting a finding is
// about, must not reach a report. The name stays, the value becomes ***.

// secretValue is a value in quotes, in RouterOS brackets, or up to the next space
const secretValue = `(\\?"(?:[^"\\]|\\.)*"?|'[^']*'?|\([^)]*\)?|[^\s"'(,;}\]\[{]+)`

// secretNames end the name of a password or key
const secretNames = `(?:secrets?|password|passwd|passphrase|passcode|pwd|phash|password-?hash|api_?key|access_?key|account_?key|tokens?|credentials?|connection_?string|private[_-]?key|shared[_-]?key|validationkey|decryptionkey)`

// the last group of each pattern is the value
var secretPatterns = []*regexp.Regexp{
	//<phash>x</phash>, and the <key> of a PAN-OS preshared key
	regexp.MustCompile(`(?i)<(?:[\w-]*` + secretNames + `|key)(?:\s[^<>]*)?>\s*(<!\[CDATA\[.*?(?:\]\]>|$)|[^<]+)`),
	//secret=x, "password": "x", validationKey="x"
	regexp.MustCompile(`(?i)[\w.-]*` + secretNames + `\\?["']?\s*[:=]\s*` + secretValue),
	//the private members of a JSON Web Key
	regexp.MustCompile(`["'](?:d|p|q|dp|dq|qi|k)["']\s*:\s*("[^"]{8,}"?)`),
	//passphrase x, preshared-key x, pre-shared-key ascii-text "x", pre-shared-key key x
	regexp.MustCompile(`(?i)(?:^|[\s{;])(?:pre-?shared-key(?:-encrypted)?|ppk-secret|psksecret|passphrase|encrypted-password|phash|authentication-password|privacy-(?:password|key))\s+(?:(?:ascii-text|hexadecimal|key|ENC)\s+)?` + secretValue),
	//snmp-server user u g v3 auth md5 x priv aes 256 y, ntp authentication-key 1 md5 x
	regexp.MustCompile(`(?i)(?:^|\s)(?:auth|priv)\s+(?:md5|sha(?:-2)?(?:\s+\d{3})?|sha\d+|3?des|aes(?:\s+\d{3})?)\s+` + secretValue),
	regexp.MustCompile(`(?i)(?:^|\s)authentication-key\s+\d+\s+(?:(?:hmac-)?(?:md5|sha\S*)|type\s+\S+\s+value)\s+` + secretValue),
}

// secretGroup opens an object or a list of secrets: "adminPassword": {"value": "x"}, "tokens": ["x"]
var secretGroup = regexp.MustCompile(`(?i)` + secretNames + `\\?["']?\s*[:=]\s*[\[{]`)

// secretOption is a password given as an option: -storepass x, -passout pass:x, ssh-keygen -N x, --password x, sshpass -p x
var secretOption = regexp.MustCompile(`(?i)(?:\s-(?:storepass|keypass|srcstorepass|deststorepass|destkeypass|srckeypass|password|-password|-passphrase|-passwd)[= ]\s*|\s-(?:passin|passout|pass|password)\s+pass:|\bssh-keygen\b.*?\s-[NP]\s*|\bsshpass\s+-p\s*)` + secretValue)

type span struct{ from, to int }

// secretSpans are the places of secret values in text, in order and not overlapping
func secretSpans(text string) []span {
	var found []span
	for _, re := range secretPatterns {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			found = append(found, span{m[len(m)-2], m[len(m)-1]})
		}
	}
	for _, m := range secretGroup.FindAllStringIndex(text, -1) {
		if end := closing(text, m[1]-1); end > m[1] {
			found = append(found, span{m[1], end})
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].from < found[j].from })
	var out []span
	for _, s := range found {
		if n := len(out); n > 0 && s.from <= out[n-1].to {
			out[n-1].to = max(out[n-1].to, s.to)
			continue
		}
		out = append(out, s)
	}
	return out
}

// closing is the place of the bracket that closes the one at i, or the end of the text
func closing(text string, i int) int {
	depth := 0
	quoted := false
	for ; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(text)
}

// mask writes *** over the spans, as far as they lie in text[from:to]
func mask(text string, spans []span, from, to int) string {
	var b strings.Builder
	at := from
	for _, s := range spans {
		if s.to <= at || s.from >= to {
			continue
		}
		if s.from > at {
			b.WriteString(text[at:s.from])
		}
		b.WriteString("***")
		at = min(s.to, to)
	}
	if at < to {
		b.WriteString(text[at:to])
	}
	return b.String()
}

// hideSecretsAt is text without the values of secrets, and where col lies in it
func hideSecretsAt(text string, col int) (string, int) {
	spans := secretSpans(text)
	return mask(text, spans, 0, len(text)), len(mask(text, spans, 0, min(col, len(text))))
}

// hideSecrets is the text of line i without the values of secrets. A RouterOS statement goes over several lines, and
// a value can begin on one and end on another: there the whole statement is looked at.
func hideSecrets(lines []string, i int, text string, routerFile bool) string {
	if !routerFile {
		shown, _ := hideSecretsAt(text, 0)
		return shown
	}
	first := i
	for first > 0 && i-first < maxContinued && strings.HasSuffix(strings.TrimRight(lines[first-1], " \t\r"), `\`) {
		first--
	}
	var b strings.Builder
	from := 0
	for j := first; j < len(lines) && j < i+maxContinued; j++ {
		l := strings.TrimRight(lines[j], " \t\r")
		if j > first {
			l = strings.TrimLeft(l, " \t")
		}
		if j == i {
			from = b.Len()
		}
		cont := strings.HasSuffix(l, `\`)
		b.WriteString(strings.TrimSuffix(l, `\`))
		if !cont {
			break
		}
	}
	stmt := b.String()
	shown, tail := strings.TrimSpace(text), ""
	if strings.HasSuffix(shown, `\`) {
		shown, tail = shown[:len(shown)-1], `\`
	}
	if first == i {
		from = len(stmt) - len(strings.TrimLeft(stmt, " \t"))
	}
	to := min(from+len(shown), len(stmt))
	return mask(stmt, secretSpans(stmt), from, to) + tail
}

// hideOptions is a shell command without the passwords given as options
func hideOptions(text string) string {
	var spans []span
	for _, m := range secretOption.FindAllStringSubmatchIndex(text, -1) {
		spans = append(spans, span{m[2], m[3]})
	}
	return mask(text, spans, 0, len(text))
}

// longLineStart is how much of a one-line file is shown before the match
const longLineStart = 40

// around cuts a long line of a one-line JSON or XML file to the part that starts shortly before the match
func around(rel, line string, col int) string {
	switch strings.ToLower(path.Ext(rel)) {
	case ".json", ".xml", ".template":
	default:
		return line
	}
	if col <= maxSnippetChars/2 || col >= len(line) || len(line) <= maxSnippetChars {
		return line
	}
	start := col - longLineStart
	for start > 0 && !utf8.RuneStart(line[start]) {
		start--
	}
	return "..." + line[start:]
}

// maxLineWindow is how much of a long line around a match is looked at for its snippet
const maxLineWindow = 4000

// window is the part of a very long line around col, cut where a tag or a JSON member starts so that no value is cut
// in two, and where col lies in it
func window(line string, col int) (string, int) {
	if len(line) <= maxLineWindow {
		return line, col
	}
	from := max(col-maxLineWindow/2, 0)
	if from > 0 {
		if n := strings.IndexAny(line[from:col], "<,{"); n >= 0 {
			from += n
		}
	}
	return line[from:min(col+maxLineWindow/2, len(line))], col - from
}
