// Package fix rewrites weak TLS lines in server configs (nginx, Apache, HAProxy, Caddy, Dovecot,
// Postfix, OpenSSL) and, when asked, in Go code (crypto/tls). A change is kept only when a fresh scan of the changed file shows its finding
// gone and nothing new that is as bad.
package fix

import (
	"regexp"
	"slices"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/scan/source"
)

// Change is one rewritten line
type Change struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	RuleID string `json:"ruleId"`
	Before string `json:"before"`
	After  string `json:"after"`
	// Server names the software the line belongs to, for the checklist
	Server string `json:"server"`
}

// Manual is a finding that was not changed, with the reason
type Manual struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	RuleID string `json:"ruleId"`
	Reason string `json:"reason"`
}

// Result is what Config did to one file
type Result struct {
	Content []byte
	Changes []Change
	Manual  []Manual
}

// Fixable are the rules this package can rewrite
var Fixable = []string{"conf-tls-old", "conf-tls-weak-cipher", "conf-groups-no-pq"}

const (
	pqGroup     = "X25519MLKEM768"
	goodCiphers = "ECDHE+AESGCM:ECDHE+CHACHA20"
)

type rewrite struct {
	rule   string
	server string
	re     *regexp.Regexp
	to     func(m []string) string
}

// the groups of every pattern: 1 = everything before the value, last = everything after it
var rewrites = []rewrite{
	//protocols
	{"conf-tls-old", "nginx", regexp.MustCompile(`^(\s*ssl_protocols\s+)[^;#]*(;.*)$`), func(m []string) string { return m[1] + "TLSv1.2 TLSv1.3" + m[2] }},
	{"conf-tls-old", "Apache", regexp.MustCompile(`(?i)^(\s*SSL(?:Proxy)?Protocol\s+)[^#]*?(\s*(?:#.*)?)$`), func(m []string) string { return m[1] + "all -SSLv3 -TLSv1 -TLSv1.1" + m[2] }},
	{"conf-tls-old", "HAProxy", regexp.MustCompile(`^(.*\bssl-min-ver\s+)(?:SSLv3|TLSv1\.0|TLSv1\.1)\b(.*)$`), func(m []string) string { return m[1] + "TLSv1.2" + m[2] }},
	{"conf-tls-old", "HAProxy", regexp.MustCompile(`^(.*)\bforce-(?:sslv3|tlsv10|tlsv11)\b(.*)$`), func(m []string) string { return m[1] + "ssl-min-ver TLSv1.2" + m[2] }},
	{"conf-tls-old", "Caddy", regexp.MustCompile(`^(\s*protocols\s+)tls1\.[01]\b(.*)$`), func(m []string) string { return m[1] + "tls1.2" + m[2] }},
	{"conf-tls-old", "Dovecot", regexp.MustCompile(`(?i)^(\s*ssl_min_protocol\s*=\s*)(?:SSLv3|TLSv1|TLSv1\.1)(\s*)$`), func(m []string) string { return m[1] + "TLSv1.2" + m[2] }},
	{"conf-tls-old", "Postfix", regexp.MustCompile(`^(\s*(?:smtpd|smtp|lmtp)_tls_(?:mandatory_)?protocols\s*=\s*>=\s*)(?:SSLv3|TLSv1|TLSv1\.1)(\s*)$`), func(m []string) string { return m[1] + "TLSv1.2" + m[2] }},
	//cipher suites
	{"conf-tls-weak-cipher", "nginx", regexp.MustCompile(`^(\s*ssl_ciphers\s+)(?:'[^']*'|"[^"]*"|[^;\s#]+)(\s*;.*)$`), func(m []string) string { return m[1] + goodCiphers + m[2] }},
	{"conf-tls-weak-cipher", "Apache", regexp.MustCompile(`(?i)^(\s*SSL(?:Proxy)?CipherSuite\s+)(?:"[^"]*"|[^\s#"]+)(\s*(?:#.*)?)$`), func(m []string) string { return m[1] + goodCiphers + m[2] }},
	{"conf-tls-weak-cipher", "HAProxy", regexp.MustCompile(`^(\s*ssl-default-(?:bind|server)-ciphers\s+)\S+(\s*(?:#.*)?)$`), func(m []string) string { return m[1] + goodCiphers + m[2] }},
	//key exchange groups, safe on every OpenSSL: the fixed list goes, so the server's own OpenSSL picks
	//(X25519MLKEM768 first from 3.5 on, classic groups before); a list naming X25519MLKEM768 stops older
	//OpenSSL builds from loading the config at all
	{"conf-groups-no-pq", "nginx", regexp.MustCompile(`^(\s*ssl_ecdh_curve\s+)([A-Za-z0-9][^;\s#]*)(\s*;.*)$`), func(m []string) string { return m[1] + "auto" + m[3] }},
	{"conf-groups-no-pq", "nginx", regexp.MustCompile(`^(\s*)(ssl_conf_command\s+(?:Groups|Curves|ECDHParameters)\s+[A-Za-z0-9][^;{}]*;)(\s*(?:#.*)?)$`), commentOut},
	{"conf-groups-no-pq", "Apache", regexp.MustCompile(`(?i)^(\s*)(SSLOpenSSLConfCmd\s+(?:Groups|Curves|ECDHParameters)\s+[A-Za-z0-9].*)$`), commentOut},
	{"conf-groups-no-pq", "HAProxy", regexp.MustCompile(`^(\s*)(ssl-default-(?:bind|server)-curves\s+.*)$`), commentOut},
	{"conf-groups-no-pq", "HAProxy", regexp.MustCompile(`^(\s*(?:bind|server)\s.*?)\s+curves\s+\S+(.*)$`), func(m []string) string { return m[1] + m[2] }},
	{"conf-groups-no-pq", "OpenSSL", regexp.MustCompile(`(?i)^(\s*)((?:Groups|Curves)\s*=\s*(?:X25519|X448|P-?256|P-?384|P-?521|prime256v1|secp\d+r1|brainpool|ffdhe).*)$`), commentOut},
}

// removedNote starts the comment behind a group list that was taken out
const removedNote = "  # qshift fix: removed"

// pq35Rewrites keep the group list and put X25519MLKEM768 first: only for servers known to run OpenSSL 3.5+ (--openssl35)
var pq35Rewrites = []rewrite{
	{"conf-groups-no-pq", "nginx", regexp.MustCompile(`^(\s*ssl_ecdh_curve\s+)([A-Za-z0-9][^;\s#]*)(\s*;.*)$`), func(m []string) string { return m[1] + pqGroup + ":" + m[2] + m[3] }},
	{"conf-groups-no-pq", "nginx", regexp.MustCompile(`^(\s*ssl_conf_command\s+)(Groups|Curves)(\s+)([A-Za-z0-9][^;\s#]*)(.*)$`), func(m []string) string { return m[1] + m[2] + m[3] + pqGroup + ":" + m[4] + m[5] }},
	{"conf-groups-no-pq", "Apache", regexp.MustCompile(`(?i)^(\s*SSLOpenSSLConfCmd\s+)(Groups|Curves)(\s+)([A-Za-z0-9][^\s#]*)(.*)$`), func(m []string) string { return m[1] + m[2] + m[3] + pqGroup + ":" + m[4] + m[5] }},
	//ECDHParameters names one curve; Groups takes the list in its place
	{"conf-groups-no-pq", "nginx", regexp.MustCompile(`^(\s*ssl_conf_command\s+)ECDHParameters(\s+)([A-Za-z0-9][^;\s#]*)(.*)$`), func(m []string) string { return m[1] + "Groups" + m[2] + pqGroup + ":" + m[3] + m[4] }},
	{"conf-groups-no-pq", "Apache", regexp.MustCompile(`(?i)^(\s*SSLOpenSSLConfCmd\s+)ECDHParameters(\s+)([A-Za-z0-9][^\s#]*)(.*)$`), func(m []string) string { return m[1] + "Groups" + m[2] + pqGroup + ":" + m[3] + m[4] }},
	{"conf-groups-no-pq", "HAProxy", regexp.MustCompile(`^(\s*(?:(?:bind|server|default-server)\s.*?\bcurves|ssl-default-(?:bind|server)-curves)\s+)((?i:X25519|X448|P-?256|P-?384|P-?521|prime256v1|secp\d+r1|brainpool|ffdhe)[^\s#]*)(.*)$`), func(m []string) string { return m[1] + pqGroup + ":" + m[2] + m[3] }},
	{"conf-groups-no-pq", "OpenSSL", regexp.MustCompile(`(?i)^(\s*(?:Groups|Curves)\s*=\s*)((?:X25519|X448|P-?256|P-?384|P-?521|prime256v1|secp\d+r1|brainpool|ffdhe)[^\s#]*)(.*)$`), func(m []string) string { return m[1] + pqGroup + ":" + m[2] + m[3] }},
}

// commentOut keeps the old line as a comment, so the change is easy to see and to undo
func commentOut(m []string) string {
	old := strings.TrimRight(strings.Join(m[2:], ""), " \t")
	return m[1] + "# " + old + removedNote + ", the server's OpenSSL picks the groups (X25519MLKEM768 first from OpenSSL 3.5)"
}

// template markers: the real value is filled in later, so the line is left alone
var templated = regexp.MustCompile(`\{\{|\{%|<%|\$\{|\$[A-Za-z_]|%%\w+%%|@@?\w+@|\b__\w+__\b`)

var (
	//a highest version below TLS 1.2 next to the lowest one: raising one alone leaves no version at all
	oldMax = regexp.MustCompile(`(?m)^[^#\n]*\b(?:ssl-max-ver\s+(?:SSLv3|TLSv1\.[01])|force-(?:sslv3|tlsv10|tlsv11)\b.*\bssl-m(?:in|ax)-ver|ssl-m(?:in|ax)-ver\b.*\bforce-(?:sslv3|tlsv10|tlsv11))\b|^\s*protocols\s+tls1\.[01]\s+tls1\.[01]\b`)
)

var levelRank = map[model.Level]int{model.LevelCritical: 0, model.LevelHigh: 1, model.LevelMedium: 2, model.LevelInfo: 3, model.LevelOK: 4}

type key struct {
	rule string
	line int
}

func open(fs []model.Finding) map[key]model.Level {
	out := map[key]model.Level{}
	for _, f := range fs {
		if !f.Suppressed {
			out[key{f.RuleID, f.Location.Line}] = f.Level
		}
	}
	return out
}

// Options change what Config writes
type Options struct {
	// OpenSSL35 says every server that reads these configs runs OpenSSL 3.5 or newer (or BoringSSL / AWS-LC):
	// group lists keep their groups and get X25519MLKEM768 first, instead of being removed
	OpenSSL35 bool
}

// Config rewrites the fixable findings of one config file. rel is the path used in the results.
func Config(rel string, content []byte, set *rules.Set, opts Options) Result {
	list := rewrites
	if opts.OpenSSL35 {
		list = append(append([]rewrite{}, pq35Rewrites...), rewrites...)
	}
	return apply(rel, "conf", Fixable, content, set, func(rule string, lines []string, n int) (edit, string) {
		if templated.MatchString(lines[n-1]) {
			return edit{}, "the line is filled from a template variable"
		}
		body := noEOL(lines[n-1])
		if goesOn(body) || n > 1 && goesOn(noEOL(lines[n-2])) {
			return edit{}, "the setting goes on over several lines"
		}
		if rule == "conf-tls-old" && (haproxyOrCaddy.MatchString(body)) && oldMax.Match(content) {
			return edit{}, "a highest version below TLS 1.2 is set too: raise both together"
		}
		for _, rw := range list {
			if rw.rule != rule {
				continue
			}
			if m := rw.re.FindStringSubmatch(body); m != nil {
				return edit{line: n, to: rw.to(m), server: rw.server}, ""
			}
		}
		return edit{}, notRewritten
	})
}

var haproxyOrCaddy = regexp.MustCompile(`\bssl-min-ver\b|\bforce-(?:sslv3|tlsv1)|^\s*protocols\s`)

// goesOn reports a line continued on the next one with a backslash
func goesOn(line string) bool { return strings.HasSuffix(strings.TrimRight(line, " \t"), "\\") }

// noEOL is a line without its line end
func noEOL(line string) string { return strings.TrimRight(line, "\r\n") }

const notRewritten = "this form of the directive is not rewritten automatically"

// edit is the new text of one line (without its line end)
type edit struct {
	line   int
	to     string
	server string
}

// apply asks rewrite for a new line for every open finding of the given rules, and keeps it only when a
// rescan of the file shows the finding gone and nothing new as bad as high
func apply(rel, lang string, fixable []string, content []byte, set *rules.Set, rewrite func(rule string, lines []string, n int) (edit, string)) Result {
	rs := set.ForLanguage(lang)
	res := Result{Content: content}
	lines := strings.SplitAfter(string(content), "\n")
	for _, f := range source.ScanFile(rel, lang, content, rs) {
		if f.Suppressed || !slices.Contains(fixable, f.RuleID) || f.Location.Line < 1 || f.Location.Line > len(lines) {
			continue
		}
		n := f.Location.Line
		manual := func(why string) { res.Manual = append(res.Manual, Manual{rel, n, f.RuleID, why}) }
		e, why := rewrite(f.RuleID, lines, n)
		if why != "" {
			manual(why)
			continue
		}
		old := lines[e.line-1]
		body := noEOL(old)
		if e.to == "" || e.to == body {
			manual(notRewritten)
			continue
		}
		//keep the change only when the rescan says it helped and broke nothing
		cur := open(source.ScanFile(rel, lang, []byte(strings.Join(lines, "")), rs))
		lines[e.line-1] = e.to + old[len(body):]
		after := open(source.ScanFile(rel, lang, []byte(strings.Join(lines, "")), rs))
		ok := true
		if _, still := after[key{f.RuleID, n}]; still {
			ok = false
		}
		for k, lvl := range after {
			if _, had := cur[k]; !had && levelRank[lvl] <= levelRank[model.LevelHigh] {
				ok = false
			}
		}
		if !ok {
			lines[e.line-1] = old
			manual("an automatic change did not pass the rescan")
			continue
		}
		res.Changes = append(res.Changes, Change{Path: rel, Line: e.line, RuleID: f.RuleID, Before: body, After: e.to, Server: e.server})
	}
	if len(res.Changes) > 0 {
		res.Content = []byte(strings.Join(lines, ""))
	}
	return res
}

// Checklist is what to confirm before the changes go live
func Checklist(changes []Change) []string {
	var out []string
	servers := map[string]bool{}
	pinned, removed, stricter := false, false, false
	for _, c := range changes {
		servers[c.Server] = true
		if c.RuleID == goCurves {
			continue
		}
		if c.RuleID == "conf-groups-no-pq" {
			//the note of a removed list names the group too, and so can a comment on the line
			if strings.Count(c.After, pqGroup) > strings.Count(c.Before, pqGroup) && !strings.Contains(c.After, removedNote) {
				pinned = true
			} else {
				removed = true
			}
		} else {
			stricter = true
		}
	}
	if pinned {
		out = append(out, "The group lists now name X25519MLKEM768 (--openssl35): every server that reads them needs OpenSSL 3.5 or newer (or BoringSSL / AWS-LC), or it will not start. Check with: openssl version, nginx -V, haproxy -vv")
	}
	if removed {
		out = append(out, "The fixed group lists were removed, so each server's OpenSSL picks: X25519MLKEM768 first from OpenSSL 3.5 on, classic groups on older versions (nothing stops working there). Servers on an older OpenSSL get post-quantum key exchange only after an update")
	}
	tests := map[string]string{
		"nginx":   "nginx: nginx -t, then systemctl reload nginx",
		"Apache":  "Apache: apachectl configtest, then systemctl reload apache2 (httpd on Red Hat)",
		"HAProxy": "HAProxy: haproxy -c -f /etc/haproxy/haproxy.cfg, then systemctl reload haproxy",
		"Caddy":   "Caddy: caddy validate --config Caddyfile, then systemctl reload caddy",
		"Dovecot": "Dovecot: doveconf -n, then systemctl reload dovecot",
		"Postfix": "Postfix: postfix check, then postfix reload",
		"OpenSSL": "OpenSSL config: restart the services that read it, and check one of them still accepts connections",
	}
	for _, s := range []string{"nginx", "Apache", "HAProxy", "Caddy", "Dovecot", "Postfix", "OpenSSL"} {
		if servers[s] {
			out = append(out, "Test the config before reloading. "+tests[s])
		}
	}
	if servers[goServer] {
		out = append(out, "Go code: run go build ./... and go test ./... with the Go version of go.mod, and gofmt -l on the changed files")
	}
	if stricter {
		out = append(out, "Old clients (and, for changed client code, old servers) that only speak TLS 1.0/1.1 or the removed cipher suites can no longer connect: check your logs if you have such devices")
	}
	if len(changes) > 0 {
		out = append(out, "After the deploy, check the live server again: qshift probe HOST, or qshiftlabs.com/check")
	}
	return out
}
