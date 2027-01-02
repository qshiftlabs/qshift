// Command qshift finds quantum-vulnerable and weak cryptography and grades it against CNSA 2.0.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/qshiftlabs/qshift/internal/baseline"
	"github.com/qshiftlabs/qshift/internal/config"
	"github.com/qshiftlabs/qshift/internal/grade"
	"github.com/qshiftlabs/qshift/internal/ignore"
	"github.com/qshiftlabs/qshift/internal/image"
	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/report/cbom"
	"github.com/qshiftlabs/qshift/internal/report/codequality"
	"github.com/qshiftlabs/qshift/internal/report/htmlreport"
	"github.com/qshiftlabs/qshift/internal/report/jsonout"
	"github.com/qshiftlabs/qshift/internal/report/markdown"
	"github.com/qshiftlabs/qshift/internal/report/sarif"
	"github.com/qshiftlabs/qshift/internal/report/text"
	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/scan/deps"
	"github.com/qshiftlabs/qshift/internal/scan/keyfiles"
	"github.com/qshiftlabs/qshift/internal/scan/source"
	"github.com/qshiftlabs/qshift/internal/walk"
	rulefiles "github.com/qshiftlabs/qshift/rules"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

// moduleVersion is the module version of a go install build (v0.2.0), "" for a local build
func moduleVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return ""
}

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

const usage = `qshift - post-quantum readiness scanner

Usage:
  qshift scan [path] [flags]   scan a folder (default .) or one file: source code, dependencies,
                               certificate and key files; reads .qshift.yml from the folder
                               a container image saved with docker save or podman save
                               (.tar or .tar.gz) is unpacked and scanned with its packages
  qshift fix [path] [--write] [--backup DIR] [--go]
                               rewrite weak TLS lines in server configs (nginx, Apache,
                               HAProxy, Caddy, Dovecot, Postfix, OpenSSL); a change is kept
                               only when a rescan of the file is clean; shows a diff by default;
                               --go also changes crypto/tls settings in Go code
  qshift probe TARGET... [flags]
                               check live servers: host[:port] or tls://host:port
                               (TLS, port 443 by default), ssh://host[:port],
                               mail through STARTTLS: smtp://, imap://, pop3://host[:port]
  qshift rules list [flags]    list rules
  qshift rules test [--rules DIR]
                               run the examples in rule files (your own with --rules)
  qshift explain RULE-ID       what a finding means and how to fix it
  qshift deadlines [--where TEXT] [--kind KIND] [--all] [--format json]
                               post-quantum dates of governments, standards bodies and vendors
  qshift logs FILE... [--format json]
                               which TLS groups the clients of a server got, from its access
                               log (nginx $ssl_curve): post-quantum share, classic clients
  qshift diff OLD.json NEW.json
                               compare two scans: what is new, what is fixed, better or worse
  qshift verify FILE|URL       check a signed readiness statement from qshiftlabs.com
  qshift mcp                   MCP server on stdin and stdout for AI coding tools
                               (tools: scan, explain, probe, deadlines, logs; writes nothing)
  qshift serve [flags]         HTTP service that checks one public server per request
                               (for the website; needs QSHIFT_PROBE_TOKEN)
  qshift version

Run "qshift scan -h" or "qshift probe -h" for flags.
`

func main() {
	if v := moduleVersion(); version == "dev" && v != "" {
		version = v
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "fix":
		return cmdFix(args[1:], stdout, stderr)
	case "probe":
		return cmdProbe(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "diff":
		return cmdDiff(args[1:], stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "deadlines":
		return cmdDeadlines(args[1:], stdout, stderr)
	case "logs":
		return cmdLogs(args[1:], stdout, stderr)
	case "mcp":
		return cmdMCP(args[1:], os.Stdin, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "qshift %s\n", version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return exitError
	}
}

// folderOf gives the folder to walk for a single file and the file's slash path in it. A file known only by its folder
// (sites-available/example.com) keeps that folder in its path; a link is followed, as the walk leaves links out.
func folderOf(file string) (root, rel string) {
	if real, err := filepath.EvalSymlinks(file); err == nil {
		file = real
	}
	root, rel = filepath.Dir(file), filepath.Base(file)
	if source.LanguageOf(rel) != "" {
		return root, rel
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return root, rel
	}
	if longer := path.Join(filepath.Base(abs), rel); source.LanguageOf(longer) != "" {
		return filepath.Dir(abs), longer
	}
	return root, rel
}

// flagExit is the exit code for flags that did not parse: asking for the help is no error
func flagExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	return exitError
}

// parseInterspersed lets flags come before or after the positional arguments
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		//after -- everything is a name, even when it starts with -
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			return append(pos, rest...), nil
		}
		args = rest
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func loadRules(extraDir string) (*rules.Set, error) {
	builtin, err := rules.Load(rulefiles.FS)
	if err != nil {
		return nil, fmt.Errorf("built-in rules: %w", err)
	}
	groups := [][]*rules.Rule{builtin}
	if extraDir != "" {
		extra, err := rules.Load(os.DirFS(extraDir))
		if err != nil {
			return nil, fmt.Errorf("rules in %s: %w", extraDir, err)
		}
		groups = append(groups, extra)
	}
	return rules.NewSet(groups...)
}

func loadInventory() (*rules.Set, error) {
	rs, err := rules.LoadInventory(rulefiles.Inventory)
	if err != nil {
		return nil, fmt.Errorf("inventory rules: %w", err)
	}
	return rules.NewSet(rs)
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rf := addReportFlags(fs)
	linkBase := fs.String("link-base", "", "Markdown summary links files to this URL plus the path, e.g. https://github.com/OWNER/REPO/blob/SHA/")
	rulesDir := fs.String("rules", "", "folder with extra rule files (*.yaml)")
	failOnPartial := fs.Bool("fail-on-partial", false, "exit 1 when code in a language without rules was found or files could not be read")
	noIgnores := fs.Bool("no-default-ignores", false, "also scan test, vendor, node_modules and similar folders")
	tests := fs.Bool("tests", false, "also scan test and example code; its findings are shown but not graded")
	staged := fs.Bool("staged", false, "scan only the files staged for the next commit (git), for a pre-commit hook")
	noGitignore := fs.Bool("no-gitignore", false, "also scan files and folders that .gitignore excludes")
	noDeps := fs.Bool("no-dependencies", false, "do not read dependency manifests and lock files")
	noSnippets := fs.Bool("no-snippets", false, "leave the source lines out of every output (for uploads that must not contain code)")
	baselinePath := fs.String("baseline", "", "baseline file: findings it lists do not count for --fail-on, so CI fails only on new ones")
	writeBaseline := fs.String("write-baseline", "", "write today's findings to this baseline file (then use it with --baseline)")
	configPath := fs.String("config", "", "config file (default: .qshift.yml or .qshift.yaml in the scanned folder)")
	noConfig := fs.Bool("no-config", false, "do not read a config file")
	withInventory := fs.Bool("inventory", false, "JSON: also list the cryptography that is fine to keep, without code lines (the qshiftlabs.com pack builds its CBOM from it)")
	cbomFindingsOnly := fs.Bool("cbom-findings-only", false, "CBOM: list only the findings, not the cryptography that is fine to keep (AES, SHA-2, TLS 1.3...)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	root := "."
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "scan takes one path")
		return exitError
	}
	if len(pos) == 1 {
		root = pos[0]
	}
	//a saved container image is unpacked to a temporary folder and scanned there
	var img *image.Info
	imageRoot := ""
	if st, err := os.Stat(root); err == nil && st.Mode().IsRegular() && image.IsArchive(root) {
		if *staged {
			fmt.Fprintln(stderr, "--staged needs a folder, not an image")
			return exitError
		}
		tmp, err := os.MkdirTemp("", "qshift-image-")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		defer os.RemoveAll(tmp)
		if img, err = image.Unpack(root, tmp); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		imageRoot, _ = filepath.Abs(root)
		if len(img.Tags) > 0 {
			imageRoot = img.Tags[0] + " (" + filepath.Base(root) + ")"
		}
		root = tmp
		*noGitignore = true
	}
	//a single file scans its folder with only that file in it
	var onlyFile string
	if st, err := os.Stat(root); err != nil {
		fmt.Fprintf(stderr, "not found: %s\n", root)
		return exitError
	} else if !st.IsDir() {
		if !st.Mode().IsRegular() {
			fmt.Fprintf(stderr, "not a folder or file: %s\n", root)
			return exitError
		}
		if *staged {
			fmt.Fprintln(stderr, "--staged needs a folder, not a file")
			return exitError
		}
		root, onlyFile = folderOf(root)
	}
	//a symlinked folder would otherwise be walked as one link and scan nothing
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	if err := refuseLinks(root, *rf.jsonPath, *rf.sarifPath, *rf.cbomPath, *rf.htmlPath, *rf.mdPath, *rf.cqPath, *writeBaseline); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}

	//flags given on the command line win over the config file
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var cfg *config.Config
	if !*noConfig {
		p := *configPath
		if p == "" {
			p = config.Find(root)
		}
		if p != "" {
			if cfg, err = config.Load(p); err != nil {
				fmt.Fprintln(stderr, err)
				return exitError
			}
			if !given["profile"] && cfg.Profile != "" {
				*rf.profile = cfg.Profile
			}
			if !given["fail-on"] && cfg.FailOn != "" {
				*rf.failOn = cfg.FailOn
			}
			if !given["tests"] && cfg.Tests != nil {
				*tests = *cfg.Tests
			}
			if !given["no-default-ignores"] && cfg.DefaultIgnores != nil {
				*noIgnores = !*cfg.DefaultIgnores
			}
			if !given["no-gitignore"] && cfg.Gitignore != nil {
				*noGitignore = !*cfg.Gitignore
			}
			if !given["no-snippets"] && cfg.Snippets != nil {
				*noSnippets = !*cfg.Snippets
			}
			if !given["rules"] && cfg.Rules != "" {
				*rulesDir = cfg.Rules
			}
			if !given["baseline"] && cfg.Baseline != "" {
				*baselinePath = cfg.Baseline
				if !filepath.IsAbs(*baselinePath) {
					*baselinePath = filepath.Join(filepath.Dir(p), *baselinePath)
				}
			}
		}
	}

	profile, threshold, err := rf.check()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	set, err := loadRules(*rulesDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	//only a CBOM and --inventory show the inventory, so other formats do not scan for it
	var inventory *rules.Set
	if ((*rf.format == "cbom" || *rf.cbomPath != "") && !*cbomFindingsOnly) || *withInventory {
		if inventory, err = loadInventory(); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}

	abs, _ := filepath.Abs(root)
	if imageRoot != "" {
		abs = imageRoot
	}
	res := &model.ScanResult{Tool: "qshift", Version: version, Root: abs, StartedAt: time.Now().UTC(), RulesLoaded: len(set.All())}
	if img != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("container image: %d layers; system folders (/usr, /lib, /bin, /var) are judged by the installed package list, not file by file", img.Layers))
		if img.Settings > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("container image: environment, entrypoint and command of the image config (%d lines) are checked as %s", img.Settings, image.ConfigFile))
		}
		if img.RPM {
			res.Warnings = append(res.Warnings, "container image: the rpm package database is not read, so OpenSSL and OpenSSH of this image were not checked")
		} else if !img.Packages {
			res.Warnings = append(res.Warnings, "container image: no list of installed packages found, so libraries such as OpenSSL in the system folders were not checked")
		}
		if len(img.Others) > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("container image: the archive holds %d more, which were not scanned: %s (save each to a file of its own)", len(img.Others), strings.Join(img.Others, ", ")))
		}
		if img.NotWritten > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("container image: %d files could not be unpacked on this system (names it does not allow)", img.NotWritten))
		}
	}
	var gitignore *ignore.Matcher
	if !*noGitignore {
		gitignore = ignore.New(root)
	}
	var stagedFiles, stagedDirs map[string]bool
	if onlyFile != "" {
		stagedFiles, stagedDirs = map[string]bool{onlyFile: true}, map[string]bool{path.Dir(onlyFile): true}
	}
	if *staged {
		if stagedFiles, stagedDirs, err = stagedPaths(root); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	exclude := func(rel string, dir bool) bool {
		if stagedFiles != nil && (dir && !stagedDirs[rel] || !dir && !stagedFiles[rel]) {
			return true
		}
		return cfg.ExcludedPath(rel, dir) || (gitignore != nil && gitignore.Ignored(rel, dir))
	}
	skipped := map[string]bool{}
	notRead := map[string]bool{}
	onSkip := func(rel string, err error) {
		notRead[rel] = true
		msg := err.Error()
		if errors.Is(err, os.ErrPermission) {
			msg = "permission denied"
		}
		if w := fmt.Sprintf("not scanned: %s (%s)", rel, msg); !skipped[w] {
			skipped[w] = true
			res.Warnings = append(res.Warnings, w)
		}
	}
	langs := map[string]bool{}
	onFile := func(l string) { langs[l] = true }
	onWarn := func(w string) {
		if !skipped[w] {
			skipped[w] = true
			res.Warnings = append(res.Warnings, w)
		}
	}
	var ignoreDirs []string
	if *noIgnores {
		*tests = false
	} else if *tests {
		ignoreDirs = source.OtherIgnoreDirs
	} else {
		ignoreDirs = source.DefaultIgnoreDirs
	}
	var ignoredMu sync.Mutex
	ignoredDirs := map[string]int{}
	onIgnoredDir := func(rel string) {
		name := strings.ToLower(path.Base(rel))
		//.git, .idea and the like hold no project code
		if strings.HasPrefix(name, ".") {
			return
		}
		ignoredMu.Lock()
		ignoredDirs[name]++
		ignoredMu.Unlock()
	}
	//one walk for the three scans
	walkOpts := walk.Options{IgnoreDirs: ignoreDirs, Exclude: exclude, OnSkip: onSkip, OnIgnoredDir: onIgnoredDir}
	list, err := walk.List(root, walkOpts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	var index map[string]string
	if *staged {
		tmp, err := os.MkdirTemp("", "qshift-staged-")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		defer os.RemoveAll(tmp)
		if list, index, err = stagedContent(root, tmp, list, stagedFiles, walk.Options{IgnoreDirs: ignoreDirs, Exclude: exclude, OnSkip: onSkip}); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	onInventory := func(inv []model.Finding) { res.Inventory = append(res.Inventory, inv...) }
	//a file two scans read counts once
	read := map[string]bool{}
	onRead := func(rel string) { read[rel] = true }
	findings, _ := source.ScanFiles(list, set, source.Options{OnRead: onRead, NoDefaultIgnores: *noIgnores, Tests: *tests, OnSkip: onSkip, OnFile: onFile, OnWarn: onWarn,
		Inventory: inventory, OnInventory: onInventory})
	findings = append(findings, source.ConfigAlgorithms(list, source.Options{NoDefaultIgnores: *noIgnores, Tests: *tests, OnSkip: onSkip})...)
	source.MarkHybrid(findings, list, onSkip)
	keyOpts := keyfiles.Options{OnSkip: onSkip, OnRead: onRead}
	if inventory != nil {
		keyOpts.OnInventory = onInventory
	}
	keyFindings, _ := keyfiles.ScanFiles(list, keyOpts)
	findings = append(findings, keyFindings...)
	if !*noDeps {
		depFindings, _, err := deps.ScanFiles(list, set, deps.Options{OnSkip: onSkip, OnRead: onRead, Index: index})
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		deps.MarkUsage(depFindings, list, onSkip)
		findings = append(findings, depFindings...)
		findings = deps.MarkGoTLSDefault(findings, list, onSkip)
	}
	files := len(read)
	if img != nil {
		for i := range findings {
			if f := &findings[i]; f.RuleID == "key-private-in-repo" {
				f.Description = strings.Replace(f.Description, "in the repository", "in the image", 1)
				f.Fix = "Make the key when the container starts, or mount it from a secret store, and rebuild the image without it: every container of this image shares the key."
			}
		}
	}
	if *tests {
		for i := range findings {
			if f := &findings[i]; !f.Suppressed && f.Location.Path != "" && source.IsTestPathIn(root, f.Location.Path) {
				f.Suppressed, f.SuppressReason = true, source.TestReason
			}
		}
	}
	source.SortFindings(findings)
	source.SortFindings(res.Inventory)
	res.Findings = findings
	if res.Findings == nil {
		res.Findings = []model.Finding{}
	}
	res.FilesScanned = files
	res.Coverage = coverageOf(list, files, len(notRead), ignoredDirs, !*noIgnores && !*tests)
	for l := range langs {
		res.Languages = append(res.Languages, l)
	}
	sort.Strings(res.Languages)
	res.FinishedAt = time.Now().UTC()
	res.Findings = grade.Apply(profile, res.Findings)
	if cfg != nil {
		var warnings []string
		res.Findings, warnings = cfg.Apply(res.Findings)
		for _, w := range warnings {
			fmt.Fprintln(stderr, "warning: "+w)
		}
		res.Excluded = cfg.Ignore
	}
	if files == 0 {
		if !*staged {
			res.Warnings = append(res.Warnings, "no files scanned: check the path, the ignore settings and .gitignore")
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintln(stderr, "warning: "+w)
	}
	//before the snippets go: fingerprints use the line of code
	if *writeBaseline != "" {
		n, err := baseline.Write(*writeBaseline, res.Findings, time.Now())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		fmt.Fprintf(stderr, "baseline: %d %s written to %s\n", n, plural(n, "finding", "findings"), *writeBaseline)
		if *baselinePath == "" {
			*baselinePath = *writeBaseline
		}
	}
	if *baselinePath != "" {
		known, err := baseline.Load(*baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		res.BaselineFile = filepath.Base(*baselinePath)
		res.NewFindings = baseline.Mark(res.Findings, known)
		fmt.Fprintf(stderr, "baseline: %d new %s not in %s\n", res.NewFindings, plural(res.NewFindings, "finding", "findings"), *baselinePath)
	}
	if *noSnippets {
		dropSnippets(res.Findings)
	}
	if *withInventory {
		res.Listed = cbom.Items(res.Inventory)
		//loaded for the JSON list: a CBOM written in the same run still lists only the findings
		if *cbomFindingsOnly {
			res.Inventory = nil
		}
	}
	summarize(res, profile)
	if files == 0 {
		noGrade(res)
	}

	o := rf.opts(threshold, *linkBase)
	o.cbomAbout.Image = imageRoot != ""
	if img == nil {
		o.cqPrefix = pathBelowWorkdir(root)
	}
	code := emit(res, set, o, stdout, stderr)
	if code == exitOK && *failOnPartial && res.Coverage.Partial {
		fmt.Fprintln(stderr, "partial scan: "+strings.Join(res.Coverage.Lines()[1:], "; "))
		return exitFindings
	}
	return code
}

// coverageOf counts what the walk found against what the scans read; testsLeftOut when test files were not scanned
func coverageOf(list []walk.File, analyzed, notRead int, ignoredDirs map[string]int, testsLeftOut bool) *model.Coverage {
	c := &model.Coverage{FilesFound: len(list), FilesAnalyzed: analyzed, NotRead: notRead}
	other := map[string]int{}
	for _, f := range list {
		if l := source.OtherLanguage(f.Rel); l != "" {
			other[l]++
		} else if testsLeftOut && source.LanguageOf(f.Rel) != "" && source.IsTestSource(f.Rel) {
			c.TestFiles++
		} else if source.IsGenerated(f.Rel) {
			c.GeneratedFiles++
		}
	}
	c.NotAnalyzed = sortedCounts(other)
	c.SkippedFolders = sortedCounts(ignoredDirs)
	c.Partial = len(c.NotAnalyzed) > 0 || c.NotRead > 0
	return c
}

// sortedCounts lists the names by count, most first, then by name
func sortedCounts(m map[string]int) []model.CoverageCount {
	out := make([]model.CoverageCount, 0, len(m))
	for k, v := range m {
		out = append(out, model.CoverageCount{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// pathBelowWorkdir is the scanned folder as a slash path ending in / when it lies below the working
// directory (a CI job scanning a subfolder of the repository), else empty
func pathBelowWorkdir(root string) string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(wd); err == nil {
		wd = real
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(wd, abs)
	if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ""
	}
	return filepath.ToSlash(rel) + "/"
}

type outputOpts struct {
	format, jsonPath, sarifPath string
	cbomPath, cbomVersion       string
	cbomAbout                   cbom.Subject
	htmlPath, title             string
	mdPath, linkBase            string
	cqPath, cqPrefix            string
	threshold                   model.Level
}

// emit writes the result in the asked formats and returns the exit code
func emit(res *model.ScanResult, set *rules.Set, o outputOpts, stdout, stderr io.Writer) int {
	model.SetPurposes(res.Findings)
	var err error
	switch o.format {
	case "text":
		err = text.Write(stdout, res)
	case "json":
		err = jsonout.Write(stdout, res)
	case "sarif":
		err = sarif.Write(stdout, res, set)
	case "cbom":
		err = cbom.Write(stdout, res, o.cbomVersion, o.cbomAbout)
	case "markdown":
		err = markdown.Write(stdout, res, markdown.Options{LinkBase: o.linkBase})
	default:
		fmt.Fprintf(stderr, "unknown format %q\n", o.format)
		return exitError
	}
	if err == nil && o.jsonPath != "" {
		err = writeFile(o.jsonPath, func(w io.Writer) error { return jsonout.Write(w, res) })
	}
	if err == nil && o.sarifPath != "" {
		err = writeFile(o.sarifPath, func(w io.Writer) error { return sarif.Write(w, res, set) })
	}
	if err == nil && o.htmlPath != "" {
		err = writeFile(o.htmlPath, func(w io.Writer) error { return htmlreport.Write(w, res, htmlreport.Options{Title: o.title}) })
	}
	if err == nil && o.mdPath != "" {
		err = writeFile(o.mdPath, func(w io.Writer) error { return markdown.Write(w, res, markdown.Options{LinkBase: o.linkBase}) })
	}
	if err == nil && o.cbomPath != "" {
		err = writeFile(o.cbomPath, func(w io.Writer) error { return cbom.Write(w, res, o.cbomVersion, o.cbomAbout) })
	}
	if err == nil && o.cqPath != "" {
		err = writeFile(o.cqPath, func(w io.Writer) error { return codequality.Write(w, res, o.cqPrefix) })
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if o.threshold != "" {
		for _, f := range res.Active() {
			if !f.Waits() && !f.Baseline && f.Level.Rank() >= o.threshold.Rank() {
				return exitFindings
			}
		}
	}
	return exitOK
}

// applyGrade sets finding levels for the profile and grades the result
func applyGrade(res *model.ScanResult, profile string) {
	res.Findings = grade.Apply(profile, res.Findings)
	summarize(res, profile)
}

// noGrade leaves the grade out when nothing was checked: an empty scan is not a pass
func noGrade(res *model.ScanResult) {
	res.Grade, res.NextSteps = "", nil
}

// summarize grades findings whose levels are already set
func summarize(res *model.ScanResult, profile string) {
	sum := grade.Summarize(profile, res.Findings)
	res.Profile, res.Grade, res.NextSteps = sum.Profile, sum.Grade, sum.Next
	//a grade over a small part of the code must not read as the grade of the project
	if c := res.Coverage; c != nil && len(c.NotAnalyzed) > 0 {
		n := 0
		for _, x := range c.NotAnalyzed {
			n += x.Count
		}
		if n > c.FilesAnalyzed {
			res.NextSteps = append([]string{fmt.Sprintf("Most code here is in %s, which qshift has no rules for yet: the grade covers only the %d %s it could read. Check the cryptography of the rest by hand.", c.NotAnalyzed[0].Name, c.FilesAnalyzed, plural(c.FilesAnalyzed, "file", "files"))}, res.NextSteps...)
		}
	}
}

func writeFile(path string, fn func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "test" {
		return cmdRulesTest(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "list" {
		fmt.Fprintln(stderr, "usage: qshift rules list [--rules dir] [--language name]\n       qshift rules test [--rules dir]")
		return exitError
	}
	fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "", "folder with extra rule files (*.yaml)")
	lang := fs.String("language", "", "only this language")
	if _, err := parseInterspersed(fs, args[1:]); err != nil {
		return flagExit(err)
	}
	set, err := loadRules(*rulesDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tLANGUAGE\tLEVEL\tALGORITHM")
	n := 0
	for _, r := range set.All() {
		if *lang != "" && !strings.EqualFold(r.Language, *lang) {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Language, r.Level(), r.Finding.Algorithm)
		n++
	}
	tw.Flush()
	fmt.Fprintf(stdout, "%d rules\n", n)
	return exitOK
}

// cmdRulesTest runs the examples of the rules in --rules, or of the built-in rules without it
func cmdRulesTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rulesDir := fs.String("rules", "", "folder with the rule files (*.yaml) to test; without it the built-in rules")
	if _, err := parseInterspersed(fs, args); err != nil {
		return flagExit(err)
	}
	set, err := loadRules(*rulesDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	list := set.All()
	if *rulesDir != "" {
		//only the rules of that folder; loadRules above checked them against the built-in ids
		if list, err = rules.Load(os.DirFS(*rulesDir)); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	tested, failed, without := 0, 0, 0
	for _, r := range list {
		res := source.CheckExamples(r)
		if res == nil {
			without++
			if *rulesDir != "" {
				fmt.Fprintf(stdout, "no examples  %s (%s)\n", r.ID, r.Source)
			}
			continue
		}
		tested++
		if len(res.Failures) == 0 {
			fmt.Fprintf(stdout, "ok    %s (%d finds, %d skips)\n", r.ID, res.Finds, res.Skips)
			continue
		}
		failed++
		for _, f := range res.Failures {
			fmt.Fprintf(stdout, "FAIL  %s (%s): %s\n", r.ID, r.Source, strings.TrimRight(f, "\n"))
		}
	}
	fmt.Fprintf(stdout, "%d rules tested, %d failed, %d without examples\n", tested, failed, without)
	if failed > 0 {
		return exitFindings
	}
	return exitOK
}

// dropSnippets clears the code lines; live server findings keep theirs (banner, certificate name)
func dropSnippets(fs []model.Finding) {
	for i := range fs {
		if fs[i].Location.Endpoint == "" {
			fs[i].Snippet = ""
		}
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
