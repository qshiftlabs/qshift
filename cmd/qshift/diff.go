package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/qshiftlabs/qshift/internal/baseline"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/report/markdown"
	"github.com/qshiftlabs/qshift/internal/report/text"
)

// grades from worst to best
var gradeOrder = []string{"F", "D", "C", "B", "A", "A+"}

func gradeRank(g string) int {
	for i, x := range gradeOrder {
		if x == g {
			return i
		}
	}
	return -1
}

// diffResult is the comparison of two scans, also the JSON output.
type diffResult struct {
	OldGrade string          `json:"oldGrade,omitempty"`
	NewGrade string          `json:"newGrade,omitempty"`
	Verdict  string          `json:"verdict"`
	Summary  string          `json:"summary"`
	Old      map[string]int  `json:"oldCounts"`
	New      map[string]int  `json:"newCounts"`
	Added    []model.Finding `json:"added"`
	Fixed    []model.Finding `json:"fixed"`
}

func readResult(path string) (*model.ScanResult, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var res model.ScanResult
	if err := json.NewDecoder(io.LimitReader(r, 256<<20)).Decode(&res); err != nil {
		return nil, fmt.Errorf("%s: not a qshift JSON result: %w", path, err)
	}
	if res.Tool != "qshift" {
		return nil, fmt.Errorf("%s: not a qshift JSON result (write one with --format json or --json FILE)", path)
	}
	return &res, nil
}

// counted are the findings that count: not suppressed, not ok
func counted(fs []model.Finding) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if !f.Suppressed && f.Level != model.LevelOK {
			out = append(out, f)
		}
	}
	return out
}

func countLevels(fs []model.Finding) map[string]int {
	m := map[string]int{}
	for _, l := range []model.Level{model.LevelCritical, model.LevelHigh, model.LevelMedium, model.LevelInfo} {
		m[string(l)] = 0
	}
	for _, f := range fs {
		m[string(f.Level)]++
	}
	return m
}

func compareScans(oldRes, newRes *model.ScanResult) diffResult {
	oldF, newF := counted(oldRes.Findings), counted(newRes.Findings)
	oldFP, newFP := baseline.Fingerprints(oldF), baseline.Fingerprints(newF)
	inOld, inNew := map[string]bool{}, map[string]bool{}
	for _, fp := range oldFP {
		inOld[fp] = true
	}
	for _, fp := range newFP {
		inNew[fp] = true
	}
	d := diffResult{OldGrade: oldRes.Grade, NewGrade: newRes.Grade, Old: countLevels(oldF), New: countLevels(newF), Added: []model.Finding{}, Fixed: []model.Finding{}}
	for i, f := range newF {
		if !inOld[newFP[i]] {
			d.Added = append(d.Added, f)
		}
	}
	for i, f := range oldF {
		if !inNew[oldFP[i]] {
			d.Fixed = append(d.Fixed, f)
		}
	}
	byLevel := func(fs []model.Finding) {
		sort.SliceStable(fs, func(i, j int) bool { return fs[i].Level.Rank() > fs[j].Level.Rank() })
	}
	byLevel(d.Added)
	byLevel(d.Fixed)

	serious := func(m map[string]int) int { return m["critical"] + m["high"] }
	oldS, newS := serious(d.Old), serious(d.New)
	go1, go2 := gradeRank(d.OldGrade), gradeRank(d.NewGrade)
	switch {
	case go1 >= 0 && go2 >= 0 && go2 > go1:
		d.Verdict = "better"
	case go1 >= 0 && go2 >= 0 && go2 < go1:
		d.Verdict = "worse"
	case newS < oldS && len(d.Added) == 0:
		d.Verdict = "better"
	case newS > oldS:
		d.Verdict = "worse"
	case len(d.Added) == 0 && len(d.Fixed) == 0:
		d.Verdict = "same"
	case len(d.Added) == 0:
		d.Verdict = "better"
	case len(d.Fixed) == 0:
		d.Verdict = "worse"
	default:
		d.Verdict = "mixed"
	}
	grade := ""
	if d.OldGrade != "" || d.NewGrade != "" {
		if d.OldGrade == d.NewGrade {
			grade = "grade stays " + d.NewGrade + ", "
		} else {
			grade = "grade " + orDash(d.OldGrade) + " to " + orDash(d.NewGrade) + ", "
		}
	}
	verdicts := map[string]string{"better": "Better", "worse": "Worse", "same": "No change", "mixed": "Mixed"}
	d.Summary = fmt.Sprintf("%s: %s%d new, %d fixed; quantum-vulnerable %d to %d, weak today %d to %d.",
		verdicts[d.Verdict], grade, len(d.Added), len(d.Fixed), d.Old["critical"], d.New["critical"], d.Old["high"], d.New["high"])
	return d
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output: text, json or markdown (the pull request comment of the action)")
	linkBase := fs.String("link-base", "", "markdown links file places to this URL plus the path")
	failOn := fs.String("fail-on", "", "exit 1 when a new finding at this level or worse appeared: critical, high or medium")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if len(pos) != 2 {
		fmt.Fprintln(stderr, "usage: qshift diff OLD.json NEW.json [--format text|json|markdown] [--link-base URL] [--fail-on LEVEL]\n(write the results with qshift scan --json FILE or --format json)")
		return exitError
	}
	var threshold model.Level
	if *failOn != "" {
		threshold, err = model.ParseLevel(*failOn)
		if err == nil && threshold.Rank() < model.LevelMedium.Rank() {
			err = fmt.Errorf("--fail-on must be critical, high or medium, not %s", *failOn)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	oldRes, err := readResult(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	newRes, err := readResult(pos[1])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	d := compareScans(oldRes, newRes)
	switch *format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(d); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	case "markdown":
		//the comment lists what needs work; notes stay in the reports
		var serious []model.Finding
		for _, f := range d.Added {
			if f.Level.Rank() >= model.LevelMedium.Rank() {
				serious = append(serious, f)
			}
		}
		if err := markdown.PRComment(stdout, serious, d.OldGrade, d.NewGrade, markdown.Options{LinkBase: *linkBase}); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	case "text":
		fmt.Fprintln(stdout, d.Summary)
		list := func(title string, fs []model.Finding) {
			if len(fs) == 0 {
				return
			}
			fmt.Fprintf(stdout, "\n%s (%d):\n", title, len(fs))
			for _, f := range fs {
				where := f.Location.Path
				if where == "" {
					where = f.Location.Endpoint
				} else if f.Location.Line > 0 {
					where = fmt.Sprintf("%s:%d", where, f.Location.Line)
				}
				fmt.Fprintf(stdout, "  %-8s %s  %s (%s)\n", f.Level, text.Clean(where), text.Clean(f.Algorithm), f.RuleID)
			}
		}
		list("New", d.Added)
		list("Fixed", d.Fixed)
	default:
		fmt.Fprintf(stderr, "unknown --format %q (text, json or markdown)\n", *format)
		return exitError
	}
	if threshold != "" {
		for _, f := range d.Added {
			if f.Level.Rank() >= threshold.Rank() {
				return exitFindings
			}
		}
	}
	return exitOK
}

// joinLevels is used by tests to show counts compactly
func joinLevels(m map[string]int) string {
	var b strings.Builder
	for _, l := range []string{"critical", "high", "medium", "info"} {
		fmt.Fprintf(&b, "%s=%d ", l, m[l])
	}
	return strings.TrimSpace(b.String())
}
