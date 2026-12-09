// Package markdown writes a short GitHub flavored Markdown summary, for CI job summaries and pull request comments.
package markdown

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

const (
	maxGroups = 30
	maxPlaces = 5
)

// Options carry what the result does not know.
type Options struct {
	// LinkBase turns file places into links: LinkBase + path + "#L" + line, e.g. https://github.com/o/r/blob/SHA/
	LinkBase string
}

type group struct {
	level       model.Level
	waits       bool
	rule, alg   string
	description string
	fix         string
	places      []string
	total       int
}

// Write renders the summary.
func Write(w io.Writer, res *model.ScanResult, o Options) error {
	var b strings.Builder
	c := res.Counts()
	grade := res.Grade
	if grade == "" {
		grade = "-"
	}
	fmt.Fprintf(&b, "## qshift: grade %s\n\n", grade)
	if res.Grade == "" {
		b.WriteString("No grade: nothing could be checked.\n\n")
	}
	fmt.Fprintf(&b, "Graded against the %s profile. %s.\n\n", profileName(res.Profile), scope(res))
	b.WriteString("| Quantum-vulnerable | Weak today | Below profile | Note | Ready | Waiting on others | Ignored |\n|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d |\n\n", c[model.LevelCritical], c[model.LevelHigh], c[model.LevelMedium], c[model.LevelInfo], c[model.LevelOK], res.Waiting(), suppressed(res))
	if lines := res.Coverage.Lines(); len(lines) > 1 {
		fmt.Fprintf(&b, "**Coverage:** %s.\n\n", esc(lines[0]))
		for _, l := range lines[1:] {
			fmt.Fprintf(&b, "- %s\n", esc(l))
		}
		b.WriteString("\n")
	}
	if changed := levelChanges(res); len(res.Excluded)+changed+len(res.Warnings) > 0 {
		b.WriteString("**Settings and warnings**\n\n")
		if len(res.Excluded) > 0 {
			fmt.Fprintf(&b, "- Left out by the config file: %s\n", esc(strings.Join(res.Excluded, ", ")))
		}
		if changed > 0 {
			fmt.Fprintf(&b, "- %d %s rated at a level set in the config file\n", changed, plural(changed, "finding", "findings"))
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(&b, "- %s\n", esc(w))
		}
		b.WriteString("\n")
	}
	if len(res.NextSteps) > 0 {
		b.WriteString("**Next steps**\n\n")
		for _, s := range res.NextSteps {
			fmt.Fprintf(&b, "- %s\n", esc(s))
		}
		b.WriteString("\n")
	}

	groups := groupFindings(res, o)
	if len(groups) > 0 {
		b.WriteString("| Level | Finding | Where | Fix |\n|---|---|---|---|\n")
		for i, g := range groups {
			if i == maxGroups {
				fmt.Fprintf(&b, "\n%d more kinds of finding are in the full report.\n", len(groups)-maxGroups)
				break
			}
			what := code(g.rule)
			if g.alg != "" {
				what = esc(g.alg) + " " + what
			}
			if g.description != "" {
				what += "<br>" + esc(g.description)
			}
			where := strings.Join(g.places, "<br>")
			if more := g.total - len(g.places); more > 0 {
				where += fmt.Sprintf("<br>and %d more", more)
			}
			lvl := levelName(g.level)
			if g.waits {
				lvl = "Waiting on others"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", lvl, what, where, esc(g.fix))
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func groupFindings(res *model.ScanResult, o Options) []*group {
	byKey := map[string]*group{}
	var out []*group
	for _, f := range res.Active() {
		if f.Level == model.LevelOK {
			continue
		}
		alg := f.Algorithm
		if f.KeySize > 0 && !strings.Contains(alg, strconv.Itoa(f.KeySize)) {
			alg = fmt.Sprintf("%s-%d", alg, f.KeySize)
		}
		desc := ""
		if f.Kind != model.KindSource {
			desc = f.Description
			if f.Algorithm != "" && strings.Contains(desc, f.Algorithm) {
				alg = ""
			}
		}
		key := f.RuleID + "\x00" + alg + "\x00" + desc + "\x00" + strconv.FormatBool(f.Waits())
		g := byKey[key]
		if g == nil {
			g = &group{level: f.Level, waits: f.Waits(), rule: f.RuleID, alg: alg, description: desc, fix: f.Fix}
			byKey[key] = g
			out = append(out, g)
		}
		g.total++
		if len(g.places) < maxPlaces {
			g.places = append(g.places, place(f, o))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		//nothing to do on waiting ones, so they come last
		if a.waits != b.waits {
			return b.waits
		}
		if a.level.Rank() != b.level.Rank() {
			return a.level.Rank() > b.level.Rank()
		}
		return a.total > b.total
	})
	return out
}

func place(f model.Finding, o Options) string {
	if f.Location.Endpoint != "" {
		return code(f.Location.Endpoint)
	}
	text := f.Location.Path
	if f.Location.Line > 0 {
		text += ":" + strconv.Itoa(f.Location.Line)
	}
	text = code(text)
	if o.LinkBase == "" || f.Location.Path == "" {
		return text
	}
	var parts []string
	for _, p := range strings.Split(f.Location.Path, "/") {
		parts = append(parts, url.PathEscape(p))
	}
	link := o.LinkBase + strings.Join(parts, "/")
	if f.Location.Line > 0 {
		link += "#L" + strconv.Itoa(f.Location.Line)
	}
	return "[" + text + "](" + link + ")"
}

// esc keeps text from breaking the table or being read as markup
func esc(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "|", "\\|", "<", "&lt;", ">", "&gt;", "*", "\\*", "_", "\\_", "`", "\\`", "[", "\\[", "]", "\\]", "\r", " ", "\n", " ")
	return r.Replace(s)
}

// code puts a path, endpoint or rule id in a code span that stays inside its table cell
func code(s string) string {
	r := strings.NewReplacer("`", "", "|", "\\|", "\r", " ", "\n", " ")
	return "`" + r.Replace(s) + "`"
}

func levelName(l model.Level) string {
	switch l {
	case model.LevelCritical:
		return "Quantum-vulnerable"
	case model.LevelHigh:
		return "Weak today"
	case model.LevelMedium:
		return "Below profile"
	case model.LevelInfo:
		return "Note"
	}
	return "Ready"
}

func profileName(p string) string {
	if p == "nist" {
		return "NIST IR 8547"
	}
	return "CNSA 2.0"
}

func scope(res *model.ScanResult) string {
	var parts []string
	if res.FilesScanned > 0 {
		parts = append(parts, fmt.Sprintf("%d %s scanned", res.FilesScanned, plural(res.FilesScanned, "file", "files")))
	}
	if n := len(res.Endpoints); n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s checked", n, plural(n, "server", "servers")))
	}
	if len(parts) == 0 {
		return "Nothing scanned"
	}
	return strings.Join(parts, ", ")
}

func suppressed(res *model.ScanResult) int {
	n := 0
	for _, f := range res.Findings {
		if f.Suppressed {
			n++
		}
	}
	return n
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func levelChanges(res *model.ScanResult) int {
	n := 0
	for _, f := range res.Findings {
		if f.LevelSetBy != "" {
			n++
		}
	}
	return n
}

// PRMarker starts every pull request comment, so the action finds its own comment to update.
const PRMarker = "<!-- qshift-pr-comment -->"

// maxPRRows bounds the comment; the job summary and the reports have the rest
const maxPRRows = 25

// PRComment writes the pull request comment: the findings a pull request adds against its base
// branch, or, when added is empty, a short note that the latest push adds none any more.
func PRComment(w io.Writer, added []model.Finding, oldGrade, newGrade string, o Options) error {
	var b strings.Builder
	b.WriteString(PRMarker + "\n")
	grades := ""
	if oldGrade != "" && newGrade != "" {
		if oldGrade == newGrade {
			grades = fmt.Sprintf(" The grade stays %s.", newGrade)
		} else {
			grades = fmt.Sprintf(" Grade %s on the base branch, %s with this pull request.", oldGrade, newGrade)
		}
	}
	if len(added) == 0 {
		fmt.Fprintf(&b, "### qshift: no new quantum-vulnerable or weak cryptography\n\nThe latest push no longer adds any finding the base branch does not have.%s\n", grades)
		_, err := io.WriteString(w, b.String())
		return err
	}
	counts := map[model.Level]int{}
	for _, f := range added {
		counts[f.Level]++
	}
	var parts []string
	for _, l := range []model.Level{model.LevelCritical, model.LevelHigh, model.LevelMedium} {
		if n := counts[l]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(levelName(l))))
		}
	}
	fmt.Fprintf(&b, "### qshift: this pull request adds %d %s\n\n%s.%s\n\n", len(added), plural(len(added), "finding", "findings"), strings.Join(parts, ", "), grades)
	b.WriteString("| Level | Where | Algorithm | Fix |\n|---|---|---|---|\n")
	for i, f := range added {
		if i == maxPRRows {
			break
		}
		alg := f.Algorithm
		if f.KeySize > 0 && !strings.Contains(alg, strconv.Itoa(f.KeySize)) {
			alg = fmt.Sprintf("%s-%d", alg, f.KeySize)
		}
		if f.Package != nil {
			alg += " (" + f.Package.Name + " " + f.Package.Version + ")"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", levelName(f.Level), place(f, o), esc(strings.TrimSpace(alg)), esc(f.Fix))
	}
	if n := len(added) - maxPRRows; n > 0 {
		fmt.Fprintf(&b, "\nAnd %d more: see the job summary or the reports artifact.\n", n)
	}
	b.WriteString("\nFindings the base branch already has are not listed. This comment is updated on every push.\n")
	_, err := io.WriteString(w, b.String())
	return err
}
