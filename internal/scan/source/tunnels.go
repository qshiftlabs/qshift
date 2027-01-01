package source

import (
	"bytes"
	"regexp"
	"strings"
)

// A device configuration often has one tunnel with a post-quantum key exchange or preshared key next to many
// classic ones. protectedLines tells them apart: it gives the lines whose classic group is used together with one,
// so that only the other tunnels are reported (rules with match.tunnel). For XML the numbers are those of the leaves.
func protectedLines(lines []string, comments []bool, leaves []xmlLeaf) map[int]bool {
	if leaves != nil {
		return protectedIn(panosXML(leaves))
	}
	text := strings.Join(lines, "\n")
	switch {
	case strings.Contains(text, "config vpn ipsec"):
		return fortiProtected(lines, comments)
	case strings.Contains(text, "crypto-profiles"):
		return protectedIn(panosSet(lines, comments))
	case strings.Contains(text, "ppk-profile"):
		return junosProtected(lines, comments)
	case strings.Contains(text, "crypto ikev2") || strings.Contains(text, "crypto isakmp"):
		return ciscoProtected(lines, comments)
	case strings.Contains(text, "ipsec") && strings.Contains(text, "ppk"):
		return routerOSProtected(lines, comments)
	}
	return nil
}

var (
	fortiEdit   = regexp.MustCompile(`^\s*edit\s+(.+?)\s*$`)
	fortiConfig = regexp.MustCompile(`^\s*config\s+(.+?)\s*$`)
	fortiEnd    = regexp.MustCompile(`^\s*(next|end)\s*$`)
	//35 to 37 are ML-KEM, 1080 and up drafts; none and 0 switch it off
	fortiPQ     = regexp.MustCompile(`^\s*set\s+(?:addke[1-7]\s+.*(?:\b(?:3[567]|10[89]\d)\b|ml-kem|kyber|bike|frodo|hqc)|ppk\s+(?:require|allow)\b)`)
	fortiPhase1 = regexp.MustCompile(`^\s*set\s+phase1name\s+(.+?)\s*$`)
)

// fortiProtected reads the edit ... next blocks of phase 1 and phase 2. A phase 2 without a method of its own is
// safe when its phase 1 has one: its keys come from that exchange too.
func fortiProtected(lines []string, comments []bool) map[int]bool {
	type block struct {
		name, phase1 string
		first, last  int
		pq           bool
	}
	var blocks []block
	open, section := -1, ""
	for i, l := range lines {
		if comments[i] {
			continue
		}
		if m := fortiConfig.FindStringSubmatch(l); m != nil {
			section = m[1]
		} else if m := fortiEdit.FindStringSubmatch(l); m != nil && strings.HasPrefix(section, "vpn ipsec phase") {
			b := block{name: strings.Trim(m[1], `"'`), first: i, last: i}
			if strings.HasPrefix(section, "vpn ipsec phase2") {
				b.phase1 = "?"
			}
			blocks = append(blocks, b)
			open = len(blocks) - 1
		} else if fortiEnd.MatchString(l) {
			open = -1
		} else if open >= 0 {
			b := &blocks[open]
			b.last = i
			b.pq = b.pq || fortiPQ.MatchString(l)
			if m := fortiPhase1.FindStringSubmatch(l); m != nil {
				b.phase1 = strings.Trim(m[1], `"'`)
			}
		}
	}
	safe := map[string]bool{}
	for _, b := range blocks {
		if b.phase1 == "" {
			safe[b.name] = b.pq
		}
	}
	out := map[int]bool{}
	for _, b := range blocks {
		if b.pq || b.phase1 != "" && safe[b.phase1] {
			for i := b.first; i <= b.last; i++ {
				out[i] = true
			}
		}
	}
	return out
}

// panosTunnels are the crypto profiles and gateways of a PAN-OS configuration, from XML or from set commands
type panosTunnels struct {
	//lines with the groups of a profile, and whether it has a post-quantum method itself
	ike, ipsec map[string]*panosProfile
	gateways   map[string]*panosGateway
	//the templates of a stack, when the file names them
	templates map[string]bool
}

type panosProfile struct {
	lines []int
	pq    bool
}

type panosGateway struct {
	profile string
	ppk     bool
	//the profile, in another template, has a method of its own
	safe bool
}

// panosTemplate is the Panorama template a line belongs to: each has profiles and gateways of its own, often with the
// same names
var panosTemplate = regexp.MustCompile(`\s(template(?:-stack)?\s+(?:"[^"]*"|\S+))\s`)

// panosStack is the list of templates a stack is made of
var panosStack = regexp.MustCompile(`^\s*set\s+template-stack\s+(?:"[^"]*"|\S+)\s+templates\s+(.+?)\s*$`)

func templateOf(all map[string]*panosTunnels, name string) *panosTunnels {
	if all[name] == nil {
		all[name] = newPanosTunnels()
	}
	return all[name]
}

func protectedIn(all map[string]*panosTunnels) map[int]bool {
	out := map[int]bool{}
	//a gateway of a template stack can use a profile of one of its templates
	for name, t := range all {
		for gw, g := range t.gateways {
			if g.profile == "" || t.ike[g.profile] != nil {
				continue
			}
			pq, found := true, false
			for other, o := range all {
				if p := o.ike[g.profile]; other != name && p != nil && (len(t.templates) == 0 || t.templates[other]) {
					o.gateways[name+" "+gw] = g
					found, pq = true, pq && p.pq
				}
			}
			g.safe = found && pq
		}
	}
	for _, t := range all {
		for i := range t.protected() {
			out[i] = true
		}
	}
	return out
}

func newPanosTunnels() *panosTunnels {
	return &panosTunnels{map[string]*panosProfile{}, map[string]*panosProfile{}, map[string]*panosGateway{}, map[string]bool{}}
}

func profileOf(m map[string]*panosProfile, name string) *panosProfile {
	if m[name] == nil {
		m[name] = &panosProfile{}
	}
	return m[name]
}

func (t *panosTunnels) gateway(name string) *panosGateway {
	if t.gateways[name] == nil {
		t.gateways[name] = &panosGateway{}
	}
	return t.gateways[name]
}

// protected gives the lines of IKE profiles with a method of their own or used only by gateways with a preshared
// key, and of IPsec profiles with a method of their own or when every gateway is safe
func (t *panosTunnels) protected() map[int]bool {
	out := map[int]bool{}
	add := func(p *panosProfile) {
		for _, i := range p.lines {
			out[i] = true
		}
	}
	all := len(t.gateways) > 0
	for _, g := range t.gateways {
		all = all && (g.ppk || g.safe || t.ike[g.profile] != nil && t.ike[g.profile].pq)
	}
	for name, p := range t.ike {
		used, ppk := false, true
		for _, g := range t.gateways {
			if g.profile == name {
				used, ppk = true, ppk && g.ppk
			}
		}
		if p.pq || used && ppk {
			add(p)
		}
	}
	for _, p := range t.ipsec {
		if p.pq || all {
			add(p)
		}
	}
	return out
}

var (
	panosKEM        = regexp.MustCompile(`(?i)^(ml-kem|kyber|bike|frodo|hqc)`)
	panosSetProfile = regexp.MustCompile(`^\s*set\s+(?:.*\s)?(ike|ipsec)-crypto-profiles\s+("[^"]*"|\S+)\s+(.*)$`)
	panosSetGateway = regexp.MustCompile(`^\s*set\s+(?:.*\s)?ike\s+gateway\s+("[^"]*"|\S+)\s+(.*)$`)
	panosSetKEM     = regexp.MustCompile(`(?i)\bake(?:-[1-7])?\s+(?:\[\s*)?(?:\S+\s+)*(?:ml-kem|kyber|bike|frodo|hqc)`)
	panosSetUses    = regexp.MustCompile(`\bike-crypto-profile\s+("[^"]*"|\S+)`)
	panosSetPPK     = regexp.MustCompile(`\bpq-ppk\s+enabled\s+yes\b`)
)

func panosSet(lines []string, comments []bool) map[string]*panosTunnels {
	all := map[string]*panosTunnels{}
	for i, l := range lines {
		if comments[i] {
			continue
		}
		name := ""
		if m := panosTemplate.FindStringSubmatch(l); m != nil {
			name = m[1]
		}
		t := templateOf(all, name)
		if m := panosStack.FindStringSubmatch(l); m != nil {
			for _, w := range strings.Fields(strings.Trim(m[1], "[] ")) {
				t.templates["template "+w] = true
			}
		}
		if m := panosSetProfile.FindStringSubmatch(l); m != nil {
			p := profileOf(t.ike, m[2])
			if m[1] == "ipsec" {
				p = profileOf(t.ipsec, m[2])
			}
			p.lines = append(p.lines, i)
			p.pq = p.pq || panosSetKEM.MatchString(m[3])
		} else if m := panosSetGateway.FindStringSubmatch(l); m != nil {
			g := t.gateway(m[1])
			if u := panosSetUses.FindStringSubmatch(m[2]); u != nil {
				g.profile = u[1]
			}
			g.ppk = g.ppk || panosSetPPK.MatchString(m[2])
		}
	}
	return all
}

// panosXML reads the same from an exported configuration
func panosXML(leaves []xmlLeaf) map[string]*panosTunnels {
	all := map[string]*panosTunnels{}
	for i, l := range leaves {
		t := templateOf(all, l.template)
		if strings.HasPrefix(l.template, "template-stack ") && l.has("templates") {
			t.templates["template entry="+l.value] = true
		}
		if name, ok := l.entry("ike-crypto-profiles"); ok {
			p := profileOf(t.ike, name)
			p.lines = append(p.lines, i)
			p.pq = p.pq || panosKEM.MatchString(l.value)
		}
		if name, ok := l.entry("ipsec-crypto-profiles"); ok {
			p := profileOf(t.ipsec, name)
			p.lines = append(p.lines, i)
			p.pq = p.pq || panosKEM.MatchString(l.value)
		}
		if name, ok := l.entry("gateway"); ok {
			g := t.gateway(name)
			if l.has("ike-crypto-profile") {
				g.profile = l.value
			}
			g.ppk = g.ppk || l.has("pq-ppk") && l.has("enabled") && l.value == "yes" && !l.has("keys")
		}
	}
	return all
}

// xmlLeaf is one value in an XML file with the elements around it; an element with a name attribute is kept as entry=name
type xmlLeaf struct {
	path      []string
	value     string
	template  string
	line, col int
}

func (l xmlLeaf) has(elem string) bool {
	for _, p := range l.path {
		if p == elem {
			return true
		}
	}
	return false
}

// entry is the name of the <entry name="..."> right below elem
func (l xmlLeaf) entry(elem string) (string, bool) {
	for i, p := range l.path[:max(len(l.path)-1, 0)] {
		if p == elem {
			if name, ok := strings.CutPrefix(l.path[i+1], "entry="); ok {
				return name, true
			}
		}
	}
	return "", false
}

// text is what the rules see: <dh-group><member>group2</member>
func (l xmlLeaf) text() string {
	n := len(l.path)
	s := "<" + l.path[n-1] + ">" + l.value + "</" + l.path[n-1] + ">"
	if n > 1 {
		s = "<" + l.path[n-2] + ">" + s
	}
	return s
}

var (
	xmlToken = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)|<!\[CDATA\[.*?(?:\]\]>|$)|<[?!][^>]*>|<(/?)([\w.-]+)([^<>]*?)(/?)>`)
	xmlName  = regexp.MustCompile(`\bname\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

// isPanosXML reports whether the content is a PAN-OS configuration in XML, whatever the name of the file
func isPanosXML(content []byte) bool {
	for _, m := range panosMarks {
		if bytes.Contains(content, m) {
			return true
		}
	}
	return false
}

func xmlTemplate(stack []string) string {
	for k := 0; k+1 < len(stack); k++ {
		if (stack[k] == "template" || stack[k] == "template-stack") && strings.HasPrefix(stack[k+1], "entry=") {
			return stack[k] + " " + stack[k+1]
		}
	}
	return ""
}

// xmlLeaves lists the values of an XML file that may not be well formed; comments are left out
func xmlLeaves(content string) []xmlLeaf {
	out := []xmlLeaf{}
	var stack []string
	line, lineStart, pos := 0, 0, 0
	//advance keeps line and lineStart right up to byte i
	advance := func(i int) {
		for {
			n := strings.IndexByte(content[pos:i], '\n')
			if n < 0 {
				break
			}
			pos += n + 1
			line++
			lineStart = pos
		}
		pos = i
	}
	end := 0
	for _, m := range xmlToken.FindAllStringSubmatchIndex(content, -1) {
		raw := content[end:m[0]]
		if v := strings.TrimSpace(raw); v != "" && len(stack) > 0 {
			at := end + strings.Index(raw, v)
			advance(at)
			tail := stack[max(len(stack)-8, 0):]
			out = append(out, xmlLeaf{path: append([]string(nil), tail...), value: v, template: xmlTemplate(stack), line: line, col: at - lineStart})
		}
		end = m[1]
		if m[4] < 0 {
			continue
		}
		name := content[m[4]:m[5]]
		switch {
		case m[2] < m[3]:
			//close up to the element, when one is open
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k] == name || name == "entry" && strings.HasPrefix(stack[k], "entry=") {
					stack = stack[:k]
					break
				}
			}
		case m[8] == m[9]:
			if a := xmlName.FindStringSubmatch(content[m[6]:m[7]]); name == "entry" && a != nil {
				name = "entry=" + a[1] + a[2]
			}
			stack = append(stack, name)
		}
	}
	return out
}

var (
	//a note, or a quoted text that can hold the same signs
	junosNote = regexp.MustCompile(`"[^"]*"|/\*.*?(?:\*/|$)`)
	//the other lines of a configuration in set form
	junosVerb = regexp.MustCompile(`^(?:delete|deactivate|activate|annotate|insert|rename|protect|unprotect|replace)$`)
	junosWord = regexp.MustCompile(`"[^"]*"|[{};\[\]]|[^\s{};\[\]"]+`)
)

// junosStatements turns both forms of a Junos configuration into words per statement, with its line
func junosStatements(lines []string, comments []bool) (stmts [][]string, at []int) {
	var stack [][]string
	var cur []string
	inNote := false
	for i, l := range lines {
		if comments[i] {
			continue
		}
		//a note in the file: /* branch office */
		if inNote {
			k := strings.Index(l, "*/")
			if k < 0 {
				continue
			}
			inNote, l = false, l[k+2:]
		}
		l = junosNote.ReplaceAllStringFunc(l, func(m string) string {
			if m[0] == '"' {
				return m
			}
			inNote = len(m) < 4 || !strings.HasSuffix(m, "*/")
			return " "
		})
		words := junosWord.FindAllString(l, -1)
		if len(words) > 0 && words[0] == "set" && len(stack) == 0 && len(cur) == 0 {
			stmts, at = append(stmts, words[1:]), append(at, i)
			continue
		}
		if len(words) > 0 && len(stack) == 0 && len(cur) == 0 && junosVerb.MatchString(words[0]) {
			continue
		}
		for _, w := range words {
			switch w {
			case "{":
				stack = append(stack, cur)
				cur = nil
			case "}":
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				cur = nil
			case ";":
				var full []string
				for _, s := range stack {
					full = append(full, s...)
				}
				stmts, at = append(stmts, append(full, cur...)), append(at, i)
				cur = nil
			case "[", "]":
			default:
				cur = append(cur, w)
			}
		}
	}
	return stmts, at
}

// junosProtected follows gateway to policy to proposal: a proposal is safe when every gateway that uses it has a
// ppk-profile, and the groups of the IPsec policies when every gateway has one
func junosProtected(lines []string, comments []bool) map[int]bool {
	type gateway struct {
		policy string
		ppk    bool
	}
	gateways := map[string]*gateway{}
	policies := map[string][]string{}
	proposals := map[string][]int{}
	var policyLines = map[string][]int{}
	var pfs []int
	stmts, at := junosStatements(lines, comments)
	for n, s := range stmts {
		for k := 0; k+2 < len(s); k++ {
			if s[k] != "ike" && s[k] != "ipsec" {
				continue
			}
			kind, name, rest := s[k+1], s[k+2], s[k+3:]
			switch {
			case s[k] == "ipsec" && kind == "policy":
				pfs = append(pfs, at[n])
			case s[k] == "ipsec":
			case kind == "gateway" && len(rest) > 1:
				g := gateways[name]
				if g == nil {
					g = &gateway{}
					gateways[name] = g
				}
				if rest[0] == "ike-policy" {
					g.policy = rest[1]
				}
				g.ppk = g.ppk || rest[0] == "ppk-profile"
			case kind == "policy" && len(rest) > 1 && rest[0] == "proposals":
				for _, p := range rest[1:] {
					if p != "[" && p != "]" {
						policies[name] = append(policies[name], p)
					}
				}
			case kind == "policy":
				policyLines[name] = append(policyLines[name], at[n])
			case kind == "proposal":
				proposals[name] = append(proposals[name], at[n])
			}
			break
		}
	}
	all := len(gateways) > 0
	classic := map[string]bool{}
	classicPolicy := map[string]bool{}
	usedPolicy := map[string]bool{}
	used := map[string]bool{}
	for _, g := range gateways {
		all = all && g.ppk
		usedPolicy[g.policy] = true
		if !g.ppk {
			classicPolicy[g.policy] = true
		}
		for _, p := range policies[g.policy] {
			used[p] = true
			classic[p] = classic[p] || !g.ppk
		}
	}
	out := map[int]bool{}
	add := func(ls []int) {
		for _, i := range ls {
			out[i] = true
		}
	}
	for name, ls := range proposals {
		if all || used[name] && !classic[name] {
			add(ls)
		}
	}
	for name, ls := range policyLines {
		if all || usedPolicy[name] && !classicPolicy[name] {
			add(ls)
		}
	}
	if all {
		add(pfs)
	}
	return out
}

var (
	ciscoPQ      = regexp.MustCompile(`(?i)\bpqc\s+mlkem|\bml-?kem|\bkey-exchange-method\s+(?:\S+\s+)*?(?:3[567])\b`)
	ciscoPeer    = regexp.MustCompile(`^\s+peer\s+\S`)
	ciscoPeerPPK = regexp.MustCompile(`^\s+ppk\s+(manual|dynamic)\b`)
)

// ciscoProtected reads the blocks of a running configuration: a header at the start of a line, its settings indented.
// An IKEv2 proposal is safe with a method of its own, or when every peer of the keyrings has a preshared key; the
// groups for PFS when all proposals are and nothing uses IKEv1.
func ciscoProtected(lines []string, comments []bool) map[int]bool {
	type block struct {
		header      string
		first, last int
		pq          bool
	}
	var blocks []block
	peers, withPPK, counted := 0, 0, false
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if comments[i] || t == "" || strings.HasPrefix(t, "!") {
			continue
		}
		if indentOf(l) == 0 {
			blocks = append(blocks, block{header: t, first: i, last: i})
			continue
		}
		if len(blocks) == 0 {
			continue
		}
		b := &blocks[len(blocks)-1]
		b.last = i
		b.pq = b.pq || ciscoPQ.MatchString(l)
		if strings.HasPrefix(b.header, "crypto ikev2 keyring") {
			if ciscoPeer.MatchString(l) {
				peers++
				counted = false
			} else if ciscoPeerPPK.MatchString(l) && !counted {
				//manual and dynamic in one peer
				withPPK++
				counted = true
			}
		}
	}
	ppk := peers > 0 && withPPK >= peers
	all, ikev1, proposals := true, false, 0
	out := map[int]bool{}
	for _, b := range blocks {
		switch {
		case strings.HasPrefix(b.header, "crypto ikev2 proposal") || strings.HasPrefix(b.header, "crypto ikev2 policy") && !strings.Contains(b.header, "policy default"):
			//an IOS policy only names proposals, an ASA policy holds the groups
			proposals++
			if !b.pq && !ppk {
				all = all && strings.HasPrefix(b.header, "crypto ikev2 policy") && !ciscoHasGroup(lines[b.first:b.last+1])
				continue
			}
			for i := b.first; i <= b.last; i++ {
				out[i] = true
			}
		case strings.HasPrefix(b.header, "crypto isakmp policy") || strings.HasPrefix(b.header, "crypto ikev1 policy"):
			ikev1 = true
		}
	}
	if !all || ikev1 || proposals == 0 && !ppk {
		return out
	}
	for _, b := range blocks {
		if strings.HasPrefix(b.header, "crypto map") || strings.HasPrefix(b.header, "crypto ipsec profile") || strings.HasPrefix(b.header, "crypto dynamic-map") {
			for i := b.first; i <= b.last; i++ {
				out[i] = true
			}
		}
	}
	return out
}

var ciscoGroup = regexp.MustCompile(`^\s+group\s+\d`)

func ciscoHasGroup(lines []string) bool {
	for _, l := range lines {
		if ciscoGroup.MatchString(l) {
			return true
		}
	}
	return false
}

var (
	routerPPK     = regexp.MustCompile(`\bppk="?(psk|qkd)`)
	routerProfile = regexp.MustCompile(`\bdh-group=`)
	routerPFS     = regexp.MustCompile(`\bpfs-group=`)
)

// routerOSProtected reads statements, which can go over several lines: a profile is safe with ppk=psk or ppk=qkd,
// the proposals when every profile is
func routerOSProtected(lines []string, comments []bool) map[int]bool {
	out := map[int]bool{}
	var proposals []int
	profiles, safe := 0, 0
	for i := 0; i < len(lines); i++ {
		if comments[i] {
			continue
		}
		last := i
		for last < len(lines)-1 && strings.HasSuffix(strings.TrimRight(lines[last], " \t\r"), `\`) {
			last++
		}
		stmt := strings.Join(lines[i:last+1], "\n")
		ppk := routerPPK.MatchString(stmt)
		if routerProfile.MatchString(stmt) {
			profiles++
			if ppk {
				safe++
			}
		}
		for j := i; j <= last; j++ {
			if ppk {
				out[j] = true
			}
			if routerPFS.MatchString(stmt) {
				proposals = append(proposals, j)
			}
		}
		i = last
	}
	if profiles > 0 && profiles == safe {
		for _, i := range proposals {
			out[i] = true
		}
	}
	return out
}
