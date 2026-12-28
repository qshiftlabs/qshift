// Package htmlreport writes a single self-contained HTML readiness report (inline CSS, no scripts, no outside requests).
package htmlreport

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/deadlines"
	"github.com/qshiftlabs/qshift/internal/certs"
	"github.com/qshiftlabs/qshift/internal/grade"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/probe/sshprobe"
	"github.com/qshiftlabs/qshift/internal/probe/tlsprobe"
)

//go:embed report.html.tmpl
var tmplText string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"plural": plural,
}).Parse(tmplText))

// maxPlaces is how many locations one finding group lists before "and N more".
const maxPlaces = 12

// Options carry what the result does not know.
type Options struct {
	// Title names the subject, for example the repository or company; default is the scanned folder or the servers
	Title string
	Now   time.Time
}

type levelInfo struct {
	Level   model.Level
	Label   string
	Meaning string
}

var levelText = map[model.Level]levelInfo{
	model.LevelCritical: {model.LevelCritical, "Quantum-vulnerable", "public-key crypto a large quantum computer breaks: RSA, ECC, Diffie-Hellman"},
	model.LevelHigh:     {model.LevelHigh, "Weak today", "broken or deprecated now, without any quantum computer: MD5, SHA-1, DES, old TLS"},
	model.LevelMedium:   {model.LevelMedium, "Below profile", "acceptable, but not a parameter set the profile asks for"},
	model.LevelInfo:     {model.LevelInfo, "Note", "worth knowing, not a problem by itself"},
	model.LevelOK:       {model.LevelOK, "Ready", "already on an algorithm the profile accepts"},
}

// waitingInfo labels quantum-vulnerable findings nobody can fix yet (model.Finding.Waits)
var waitingInfo = levelInfo{"waiting", "Waiting on others", "quantum-vulnerable, but nobody can fix it yet (public CAs, SSH software); does not lower the grade"}

type countRow struct {
	levelInfo
	N   int
	Pct string
}

type group struct {
	levelInfo
	RuleID      string
	Algorithm   string
	Description string
	Fix         string
	FixURL      string
	CNSA2       string
	Purpose     string
	PurposeNote string
	order       int
	Places      []string
	More        int
	Total       int
}

type area struct {
	ID     string
	Title  string
	Intro  string
	Groups []group
	Count  int
}

type server struct {
	Address  string
	Kind     string
	Lines    [][2]string
	Problems int
}

type ignored struct {
	Place, RuleID, Algorithm, Reason, By string
}

type levelChange struct {
	Place, RuleID, From, To, By string
}

type milestone struct {
	Label, Text, Source string
	Past                bool
}

type view struct {
	Title, Date, ProfileName, ProfileText, Grade, Headline string
	Version, Root, Started, Finished                       string
	Next                                                   []string
	Order                                                  string
	// Places is the "N findings to fix in M places" line, BigPlaces the places with more than one
	Places                                  string
	BigPlaces                               []model.Place
	Counts                                  []countRow
	Total, Active, Suppressed, Files, Rules int
	Milestones                              []milestone
	Areas                                   []area
	Servers                                 []server
	Ignored                                 []ignored
	Scope                                   []string
	// Coverage after its first line: what the scan left out
	Coverage []string
	// what the config changed and what could not be scanned, so a reader sees it next to the grade
	Excluded, Warnings []string
	LevelChanges       []levelChange
}

var areaOrder = []struct{ id, title, intro string }{
	{"servers", "Live servers", "What each server offers to every client that connects, read with one connection per protocol version and key exchange group."},
	{"keys", "Certificates and keys", "Certificate and key files stored in the scanned folder, and the certificates the servers sent."},
	{"code", "Source code", "Calls to cryptographic libraries in the source code."},
	{"config", "Configuration", "TLS, SSH and OpenSSL settings in server config files, and build settings that change the key exchange."},
	{"deps", "Dependencies", "Crypto libraries named in dependency manifests and lock files."},
}

func areaOf(f model.Finding) string {
	switch {
	case f.Kind == model.KindCertificate:
		return "keys"
	case f.Kind == model.KindEndpoint:
		return "servers"
	case f.Kind == model.KindConfig:
		return "config"
	case f.Kind == model.KindDependency:
		return "deps"
	}
	return "code"
}

// Write renders the report.
func Write(w io.Writer, res *model.ScanResult, o Options) error {
	places := res.Places()
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	v := view{
		Title:       o.Title,
		Date:        o.Now.Format("2 January 2006"),
		Grade:       res.Grade,
		Next:        res.NextSteps,
		Order:       model.SplitText(res.PurposeSplit()),
		Places:      model.PlacesText(places),
		BigPlaces:   model.BigPlaces(places),
		Version:     res.Version,
		Root:        res.Root,
		Started:     res.StartedAt.UTC().Format("2006-01-02 15:04 MST"),
		Finished:    res.FinishedAt.UTC().Format("2006-01-02 15:04 MST"),
		Files:       res.FilesScanned,
		Rules:       res.RulesLoaded,
		Excluded:    res.Excluded,
		Warnings:    res.Warnings,
		ProfileName: grade.ProfileName(res.Profile),
		ProfileText: grade.ProfileText(res.Profile),
	}
	if v.Title == "" {
		v.Title = defaultTitle(res)
	}
	if v.Grade == "" {
		v.Grade = "-"
	}

	counts := map[model.Level]int{}
	waiting := 0
	byArea := map[string]map[string]*group{}
	for _, f := range res.Findings {
		v.Total++
		if f.LevelSetBy != "" {
			v.LevelChanges = append(v.LevelChanges, levelChange{Place: place(f), RuleID: f.RuleID, From: string(f.OriginalLevel), To: string(f.Level), By: f.LevelSetBy})
		}
		if f.Suppressed {
			v.Suppressed++
			v.Ignored = append(v.Ignored, ignored{Place: place(f), RuleID: f.RuleID, Algorithm: f.Algorithm, Reason: f.SuppressReason, By: f.SuppressedBy})
			continue
		}
		v.Active++
		info := levelText[f.Level]
		if f.Waits() {
			info = waitingInfo
			waiting++
		} else {
			counts[f.Level]++
		}
		a := areaOf(f)
		if byArea[a] == nil {
			byArea[a] = map[string]*group{}
		}
		key := f.RuleID + "\x00" + algName(f) + "\x00" + f.Description + "\x00" + string(info.Level) + "\x00" + strconv.Itoa(f.OrderRank())
		g := byArea[a][key]
		if g == nil {
			g = &group{levelInfo: info, order: f.OrderRank(), RuleID: f.RuleID, Algorithm: algName(f), Description: f.Description, Fix: f.Fix, FixURL: f.FixDocURL, CNSA2: f.CNSA2}
			if p := model.PurposeOf(f.Primitive); p != "" && f.Level == model.LevelCritical {
				g.Purpose, g.PurposeNote = p, model.PurposeNote(p)
			}
			//server findings already name their algorithms in the sentence
			if f.Algorithm != "" && strings.Contains(f.Description, f.Algorithm) {
				g.Algorithm = ""
			}
			byArea[a][key] = g
		}
		g.Total++
		if len(g.Places) < maxPlaces {
			g.Places = append(g.Places, place(f))
		} else {
			g.More++
		}
	}
	for _, l := range model.Levels {
		pct := 0.0
		if v.Active > 0 {
			pct = float64(counts[l]) * 100 / float64(v.Active)
		}
		v.Counts = append(v.Counts, countRow{levelText[l], counts[l], strconv.FormatFloat(pct, 'f', 2, 64)})
	}
	if waiting > 0 {
		v.Counts = append(v.Counts, countRow{waitingInfo, waiting, strconv.FormatFloat(float64(waiting)*100/float64(v.Active), 'f', 2, 64)})
	}
	v.Headline = headline(v.Grade, waiting)
	for _, ad := range areaOrder {
		gs := byArea[ad.id]
		if len(gs) == 0 {
			continue
		}
		ar := area{ID: ad.id, Title: ad.title, Intro: ad.intro}
		for _, g := range gs {
			ar.Groups = append(ar.Groups, *g)
			ar.Count += g.Total
		}
		sort.Slice(ar.Groups, func(i, j int) bool {
			a, b := ar.Groups[i], ar.Groups[j]
			if a.Level.Rank() != b.Level.Rank() {
				return a.Level.Rank() > b.Level.Rank()
			}
			if a.order != b.order {
				return a.order < b.order
			}
			if a.Total != b.Total {
				return a.Total > b.Total
			}
			return a.RuleID+a.Algorithm < b.RuleID+b.Algorithm
		})
		v.Areas = append(v.Areas, ar)
	}
	v.Servers = servers(res)
	for _, m := range deadlines.All() {
		v.Milestones = append(v.Milestones, milestone{Label: m.Label, Text: m.Text, Source: m.Source, Past: m.At().Before(o.Now)})
	}
	v.Scope = scope(res)
	if lines := res.Coverage.Lines(); len(lines) > 1 {
		v.Coverage = lines[1:]
	}
	return tmpl.Execute(w, v)
}

func defaultTitle(res *model.ScanResult) string {
	if res.FilesScanned > 0 && res.Root != "" {
		return filepath.Base(res.Root)
	}
	if res.Root != "" {
		return res.Root
	}
	return "qshift scan"
}

func headline(grade string, waiting int) string {
	if grade == "A+" && waiting > 0 {
		return fmt.Sprintf("Everything that can be fixed today is done. %d quantum-vulnerable %s %s on others, such as public certificate authorities, and %s not lower the grade.", waiting, plural(waiting, "item", "items"), plural(waiting, "waits", "wait"), plural(waiting, "does", "do"))
	}
	switch grade {
	case "F":
		return "Live servers accept settings that are weak today. Fix these first: anyone on the network path can attack them now."
	case "D":
		return "Some cryptography in use is weak today, before any quantum computer exists."
	case "C":
		return "No weak cryptography, but quantum-vulnerable public-key cryptography is still in use and has to be replaced."
	case "B":
		return "No quantum-vulnerable or weak cryptography found. Some uses are below the parameter sets of the profile."
	case "A":
		return "No quantum-vulnerable or weak cryptography found. A few uses are below the parameter sets of the profile."
	case "A+":
		return "No quantum-vulnerable or weak cryptography found, and everything is at the strength of the profile."
	case "-":
		return "No grade: nothing could be checked."
	}
	return ""
}

func algName(f model.Finding) string {
	if f.KeySize > 0 && !strings.Contains(f.Algorithm, strconv.Itoa(f.KeySize)) {
		return fmt.Sprintf("%s-%d", f.Algorithm, f.KeySize)
	}
	return f.Algorithm
}

func place(f model.Finding) string {
	if f.Location.Endpoint != "" {
		return f.Location.Endpoint
	}
	in := ""
	if f.Function != "" {
		in = " in " + f.Function
	}
	if f.Location.Line > 0 {
		return fmt.Sprintf("%s:%d%s", f.Location.Path, f.Location.Line, in)
	}
	return f.Location.Path + in
}

func servers(res *model.ScanResult) []server {
	problems := map[string]int{}
	for _, f := range res.Active() {
		if f.Location.Endpoint != "" && f.Level.Rank() >= model.LevelMedium.Rank() {
			problems[f.Location.Endpoint]++
		}
	}
	var out []server
	for _, e := range res.Endpoints {
		switch r := e.(type) {
		case *tlsprobe.Result:
			s := server{Address: "tls://" + r.Address, Kind: "TLS"}
			s.Lines = append(s.Lines, [2]string{"Versions", strings.Join(r.Versions, ", ")})
			var names []string
			for _, g := range r.Groups {
				names = append(names, g.Name)
			}
			if len(names) > 0 {
				s.Lines = append(s.Lines, [2]string{"Key exchange", strings.Join(names, ", ")})
			}
			if r.Default != "" {
				s.Lines = append(s.Lines, [2]string{"A current client gets", r.Default})
			}
			if len(r.Chain) > 0 {
				s.Lines = append(s.Lines, [2]string{"Certificate", certLine(r.Chain[0])})
			}
			for _, n := range r.Notes {
				s.Lines = append(s.Lines, [2]string{"Note", n})
			}
			s.Problems = problems[s.Address]
			out = append(out, s)
		case *sshprobe.Result:
			s := server{Address: "ssh://" + r.Address, Kind: "SSH"}
			s.Lines = append(s.Lines,
				[2]string{"Software", strings.TrimPrefix(r.Banner, "SSH-2.0-")},
				[2]string{"Key exchange", strings.Join(r.Kex, ", ")},
				[2]string{"Host keys", strings.Join(r.HostKeys, ", ")})
			s.Problems = problems[s.Address]
			out = append(out, s)
		}
	}
	return out
}

func certLine(c certs.Info) string {
	key := c.KeyAlg
	if c.KeyAlg == "RSA" && c.KeyBits > 0 {
		key = fmt.Sprintf("RSA-%d", c.KeyBits)
	}
	return fmt.Sprintf("%s, %s key, signed %s by %s, valid until %s", c.Subject, key, c.SigAlg, c.Issuer, c.NotAfter.Format("2 Jan 2006"))
}

func scope(res *model.ScanResult) []string {
	var what []string
	if res.FilesScanned > 0 {
		what = append(what, fmt.Sprintf("%d %s in %s (source code in Python, JavaScript/TypeScript, Java/Kotlin, Go, C#, C/C++, Rust, PHP, Ruby, Swift, Erlang, Elixir, Dart, Lua and Zig, key generation commands in scripts, Dockerfiles and CI workflows, Kubernetes manifests, server config files, dependency manifests and lock files, and certificate and key files)", res.FilesScanned, plural(res.FilesScanned, "file", "files"), res.Root))
	}
	if n := len(res.Endpoints); n > 0 {
		what = append(what, fmt.Sprintf("%d live %s", n, plural(n, "server", "servers")))
	}
	return what
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
