package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/qshiftlabs/qshift/deadlines"
)

// cmdDeadlines lists the dated post-quantum steps of governments, standards bodies and vendors
func cmdDeadlines(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("deadlines", flag.ContinueOnError)
	fs.SetOutput(stderr)
	where := fs.String("where", "", "only items whose country, region, body or vendor contains this text, e.g. \"European Union\" or Google")
	kind := fs.String("kind", "", "only this kind: requirement, in effect, recommendation or vendor goal")
	all := fs.Bool("all", false, "also list dates that have passed")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return flagExit(err)
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "deadlines takes no arguments, only flags")
		return exitError
	}
	if !textOrJSON(*format, stderr) {
		return exitError
	}
	items, checked := deadlines.Everything()
	today := time.Now().UTC().Format("2006-01-02")
	k := strings.ToLower(*kind)
	kinds := map[string]bool{}
	for _, it := range items {
		kinds[strings.ToLower(it.Kind)] = true
	}
	if k != "" && !kinds[k] {
		fmt.Fprintf(stderr, "unknown kind %q: use %s\n", *kind, strings.Join(slices.Sorted(maps.Keys(kinds)), ", "))
		return exitError
	}
	//whole words, so NIST does not match Ministry
	whereRe := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(strings.TrimSpace(*where)) + `\b`)
	var out []deadlines.Item
	for _, it := range items {
		if !*all && periodEnd(it.Date) < today {
			continue
		}
		if *where != "" && !whereRe.MatchString(it.Jurisdiction+" "+it.Body) {
			continue
		}
		if k != "" && strings.ToLower(it.Kind) != k {
			continue
		}
		out = append(out, it)
	}
	if *format == "json" {
		if out == nil {
			out = []deadlines.Item{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(map[string]any{"checked": checked, "items": out})
		return exitOK
	}
	if len(out) == 0 {
		fmt.Fprintln(stdout, "No dates match.")
		return exitOK
	}
	for _, it := range out {
		fmt.Fprintf(stdout, "%s  %s  (%s)\n  %s: %s\n", it.Date, it.Jurisdiction, it.Kind, it.Body, it.Text)
		if it.Scope != "" {
			fmt.Fprintf(stdout, "  scope: %s\n", it.Scope)
		}
		fmt.Fprintf(stdout, "  source: %s, %s\n\n", it.Document, it.URL)
	}
	fmt.Fprintf(stdout, "%d %s; country and vendor dates checked against their sources on %s. Full list: https://qshiftlabs.com/deadlines\n", len(out), plural(len(out), "date", "dates"), checked)
	return exitOK
}

// periodEnd is the last day a date stands for: "2027" is the whole year, "2026-04" the whole month
func periodEnd(d string) string {
	switch len(d) {
	case 4:
		return d + "-12-31"
	case 7:
		return d + "-31"
	}
	return d
}
