// Package text writes the human readable terminal report.
package text

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

// Write prints findings grouped by level, waiting findings in a group of their own, then a summary.
func Write(w io.Writer, res *model.ScanResult) error {
	active := res.Active()
	for _, lvl := range model.Levels {
		var group []model.Finding
		for _, f := range active {
			if f.Level == lvl && !f.Waits() {
				group = append(group, f)
			}
		}
		writeGroup(w, strings.ToUpper(string(lvl)), group)
	}
	var waits []model.Finding
	for _, f := range active {
		if f.Waits() {
			waits = append(waits, f)
		}
	}
	writeGroup(w, "WAITING ON OTHERS", waits)

	var suppressed []model.Finding
	for _, f := range res.Findings {
		if f.Suppressed {
			suppressed = append(suppressed, f)
		}
	}
	if len(suppressed) > 0 {
		fmt.Fprintf(w, "\nSUPPRESSED (%d)\n", len(suppressed))
		for _, f := range suppressed {
			fmt.Fprintf(w, "  %s  [%s]  reason: %s\n", Clean(f.Location.String()), f.RuleID, Clean(f.SuppressReason))
		}
	}

	c := res.Counts()
	scope := fmt.Sprintf("%d files scanned, %d rules", res.FilesScanned, res.RulesLoaded)
	//a server check loads no rules, so with no answering server it still talks about servers
	if res.FilesScanned == 0 && (len(res.Endpoints) > 0 || res.RulesLoaded == 0) {
		scope = fmt.Sprintf("%d %s checked", len(res.Endpoints), plural(len(res.Endpoints), "server", "servers"))
	}
	waiting := ""
	if n := res.Waiting(); n > 0 {
		waiting = fmt.Sprintf(", %d waiting on others (nobody can fix yet, not in the grade)", n)
	}
	//the words of the website and the Markdown report; JSON keeps the level ids
	_, err := fmt.Fprintf(w, "\n%s: %d quantum-vulnerable, %d weak today, %d below profile, %d %s, %d ready, %d ignored%s\n",
		scope, c[model.LevelCritical], c[model.LevelHigh], c[model.LevelMedium],
		c[model.LevelInfo], plural(c[model.LevelInfo], "note", "notes"), c[model.LevelOK], len(suppressed), waiting)
	if err != nil {
		return err
	}
	if lines := res.Coverage.Lines(); len(lines) > 0 {
		fmt.Fprintf(w, "Coverage: %s\n", lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(w, "  %s\n", l)
		}
	}
	if res.BaselineFile != "" {
		if _, err := fmt.Fprintf(w, "%d new %s not in the baseline %s\n", res.NewFindings, plural(res.NewFindings, "finding", "findings"), res.BaselineFile); err != nil {
			return err
		}
	}
	if res.Grade == "" {
		_, err := fmt.Fprintln(w, "No grade: nothing could be checked")
		return err
	}
	if _, err := fmt.Fprintf(w, "Grade %s (%s profile)\n", res.Grade, profileName(res.Profile)); err != nil {
		return err
	}
	for _, s := range res.NextSteps {
		if _, err := fmt.Fprintf(w, "  next: %s\n", s); err != nil {
			return err
		}
	}
	return nil
}

func writeGroup(w io.Writer, title string, group []model.Finding) {
	if len(group) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s (%d)\n", title, len(group))
	for _, f := range group {
		alg := f.Algorithm
		if f.KeySize > 0 && !strings.Contains(alg, strconv.Itoa(f.KeySize)) {
			alg = fmt.Sprintf("%s-%d", f.Algorithm, f.KeySize)
		}
		known := ""
		if f.Baseline {
			known = "  (in baseline)"
		}
		fmt.Fprintf(w, "  %s  %s  [%s]%s\n", Clean(f.Location.String()), Clean(alg), f.RuleID, known)
		if f.Kind != model.KindSource && f.Description != "" {
			fmt.Fprintf(w, "      %s\n", Clean(f.Description))
		}
		if p := model.PurposeOf(f.Primitive); p != "" && f.Level == model.LevelCritical {
			fmt.Fprintf(w, "      %s: %s\n", p, model.PurposeNote(p))
		}
		if f.WaitingOn != "" {
			fmt.Fprintf(w, "      waiting on: %s\n", Clean(f.WaitingOn))
		}
		if f.Snippet != "" {
			fmt.Fprintf(w, "      %s\n", Clean(f.Snippet))
		}
		if f.Fix != "" {
			fmt.Fprintf(w, "      fix: %s\n", f.Fix)
		}
	}
}

// Clean drops control characters, so text from scanned files or servers cannot drive the terminal.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

func profileName(p string) string {
	switch p {
	case "nist":
		return "NIST IR 8547"
	case "cnsa2", "":
		return "CNSA 2.0"
	}
	return p
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
