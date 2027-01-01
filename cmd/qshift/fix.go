package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/qshiftlabs/qshift/internal/config"
	"github.com/qshiftlabs/qshift/internal/fix"
	"github.com/qshiftlabs/qshift/internal/ignore"
	"github.com/qshiftlabs/qshift/internal/scan/deps"
	"github.com/qshiftlabs/qshift/internal/scan/source"
	"github.com/qshiftlabs/qshift/internal/walk"
)

// maxConfigBytes is the largest config file fix reads
const maxConfigBytes = 2 << 20

func cmdFix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	write := fs.Bool("write", false, "change the files; without it only shows what would change")
	format := fs.String("format", "text", "stdout format: text or json")
	rulesDir := fs.String("rules", "", "folder with extra rule files (*.yaml)")
	configPath := fs.String("config", "", "config file (default: .qshift.yml in the folder)")
	noGitignore := fs.Bool("no-gitignore", false, "also look at files and folders that .gitignore excludes")
	backup := fs.String("backup", "", "folder outside the scanned one to copy each file to before --write changes it; needed when the folder is not in a git repository")
	openssl35 := fs.Bool("openssl35", false, "every server that reads these configs runs OpenSSL 3.5 or newer: keep group lists and put X25519MLKEM768 first (an older OpenSSL refuses such a list and the server does not start); default removes the list so each OpenSSL picks its own")
	goCode := fs.Bool("go", false, "also change Go code: MinVersion below TLS 1.2 becomes tls.VersionTLS12, and tls.X25519MLKEM768 goes first in a classic-only CurvePreferences (only where go.mod asks for Go 1.24 or newer); test files are left alone")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return flagExit(err)
	}
	if !textOrJSON(*format, stderr) {
		return exitError
	}
	root := "."
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "give one folder")
		return exitError
	} else if len(pos) == 1 {
		root = pos[0]
	}
	onlyFile := ""
	if st, err := os.Stat(root); err == nil && st.Mode().IsRegular() {
		root, onlyFile = folderOf(root)
	}
	if *write && *backup == "" && !inGitRepo(root) {
		fmt.Fprintln(stderr, "qshift fix --write changes files in place. "+root+" is not in a git repository, so there is no easy way back: add --backup FOLDER (outside it) to keep a copy of each file first, or run without --write to see the changes")
		return exitError
	}
	if *backup != "" {
		if inside(root, *backup) {
			fmt.Fprintln(stderr, "--backup must be outside the folder being fixed, or the server could load the copies too")
			return exitError
		}
	}
	set, err := loadRules(*rulesDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	var cfg *config.Config
	p := *configPath
	if p == "" {
		p = config.Find(root)
	}
	if p != "" {
		if cfg, err = config.Load(p); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	var gi *ignore.Matcher
	if !*noGitignore {
		gi = ignore.New(root)
	}
	list, err := walk.List(root, walk.Options{
		IgnoreDirs: source.DefaultIgnoreDirs,
		Exclude: func(rel string, dir bool) bool {
			if onlyFile != "" && rel != onlyFile && !(dir && rel == path.Dir(onlyFile)) {
				return true
			}
			return cfg.ExcludedPath(rel, dir) || (gi != nil && gi.Ignored(rel, dir))
		},
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	out := struct {
		Written   bool         `json:"written"`
		Changes   []fix.Change `json:"changes"`
		Manual    []fix.Manual `json:"manual"`
		Checklist []string     `json:"checklist"`
	}{Written: *write, Changes: []fix.Change{}, Manual: []fix.Manual{}}
	files := 0
	type pending struct {
		path, rel string
		old, new  []byte
		mode      os.FileMode
	}
	var writes []pending
	for _, f := range list {
		lang := source.LanguageOf(f.Rel)
		if lang != "conf" && (lang != "go" || !*goCode || source.IsTestPathIn(root, f.Rel)) || !f.Entry.Type().IsRegular() {
			continue
		}
		info, err := f.Entry.Info()
		if err != nil || info.Size() > maxConfigBytes {
			fmt.Fprintf(stderr, "warning: %s was not looked at: it cannot be read or is too big\n", f.Rel)
			continue
		}
		raw, err := os.ReadFile(f.Path)
		if err != nil {
			fmt.Fprintf(stderr, "warning: %s was not looked at: %v\n", f.Rel, err)
			continue
		}
		//a byte order mark goes back in front; a file in UTF-16 is only reported
		content := walk.Decode(raw)
		mark := []byte{}
		if rest, ok := bytes.CutPrefix(raw, utf8Mark); ok {
			mark, content = utf8Mark, rest
		}
		otherEncoding := len(mark) == 0 && !bytes.Equal(raw, content)
		var r fix.Result
		if lang == "go" {
			r = fix.GoCode(filepath.ToSlash(f.Rel), content, set, hybridGoModule(filepath.Dir(f.Path)))
		} else {
			r = fix.Config(filepath.ToSlash(f.Rel), content, set, fix.Options{OpenSSL35: *openssl35})
		}
		if otherEncoding {
			for _, c := range r.Changes {
				r.Manual = append(r.Manual, fix.Manual{Path: c.Path, Line: c.Line, RuleID: c.RuleID, Reason: "the file is not in UTF-8"})
			}
			r.Changes = nil
		}
		out.Manual = append(out.Manual, r.Manual...)
		if len(r.Changes) == 0 {
			continue
		}
		files++
		out.Changes = append(out.Changes, r.Changes...)
		writes = append(writes, pending{f.Path, f.Rel, raw, append(bytes.Clone(mark), r.Content...), info.Mode().Perm()})
	}
	if *write {
		//every copy is made before the first file changes
		if *backup != "" {
			for _, w := range writes {
				dst := filepath.Join(*backup, w.rel)
				if b, err := os.ReadFile(dst); err == nil && !bytes.Equal(b, w.old) {
					fmt.Fprintf(stderr, "backup: %s already holds an earlier copy of this file: give another folder (nothing was changed)\n", dst)
					return exitError
				}
			}
			for _, w := range writes {
				dst := filepath.Join(*backup, w.rel)
				if err := os.MkdirAll(filepath.Dir(dst), 0o755); err == nil {
					err = os.WriteFile(dst, w.old, w.mode)
				}
				if err != nil {
					fmt.Fprintln(stderr, "backup:", err, "(nothing was changed)")
					return exitError
				}
			}
		}
		for i, w := range writes {
			if err := os.WriteFile(w.path, w.new, w.mode); err != nil {
				fmt.Fprintln(stderr, err)
				for _, done := range writes[:i] {
					fmt.Fprintln(stderr, "already changed: "+done.rel)
				}
				fmt.Fprintf(stderr, "stopped there: %d of %d files changed\n", i, len(writes))
				return exitError
			}
		}
	}
	out.Checklist = fix.Checklist(out.Changes)
	if *format == "json" {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		e.SetEscapeHTML(false)
		if err := e.Encode(out); err != nil {
			return exitError
		}
		return exitOK
	}
	for _, c := range out.Changes {
		fmt.Fprintf(stdout, "%s:%d  %s\n  - %s\n  + %s\n", c.Path, c.Line, c.RuleID, c.Before, c.After)
	}
	switch {
	case len(out.Changes) == 0:
		fmt.Fprintln(stdout, "nothing to change automatically")
	case *write:
		fmt.Fprintf(stdout, "\nchanged %d %s in %d %s\n", len(out.Changes), plural(len(out.Changes), "line", "lines"), files, plural(files, "file", "files"))
	default:
		fmt.Fprintf(stdout, "\n%d %s in %d %s would change; run again with --write to change them\n", len(out.Changes), plural(len(out.Changes), "line", "lines"), files, plural(files, "file", "files"))
	}
	if len(out.Manual) > 0 {
		fmt.Fprintln(stdout, "\nnot changed, fix by hand (qshift explain RULE-ID):")
		for _, m := range out.Manual {
			fmt.Fprintf(stdout, "  %s:%d  %s: %s\n", m.Path, m.Line, m.RuleID, m.Reason)
		}
	}
	if len(out.Checklist) > 0 {
		fmt.Fprintln(stdout, "\nbefore the changes go live:")
		for _, c := range out.Checklist {
			fmt.Fprintf(stdout, "  - %s\n", c)
		}
	}
	return exitOK
}

// hybridGoModule says whether the go.mod that governs dir asks for a Go with X25519MLKEM768 in crypto/tls
func hybridGoModule(dir string) bool {
	d, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for {
		if mod, err := os.ReadFile(filepath.Join(d, "go.mod")); err == nil {
			return deps.HybridTLS(mod)
		}
		parent := filepath.Dir(d)
		if parent == d {
			return false
		}
		d = parent
	}
}

// inGitRepo says whether dir or a parent holds a .git folder or file
func inGitRepo(dir string) bool {
	d, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	for {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(d)
		if parent == d {
			return false
		}
		d = parent
	}
}

// inside says whether path is dir itself or below it
func inside(dir, path string) bool {
	a, err1 := realPath(dir)
	b, err2 := realPath(path)
	if err1 != nil || err2 != nil {
		return true
	}
	rel, err := filepath.Rel(a, b)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// realPath is the absolute path with links followed, also when its last folders are not there yet
func realPath(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for dir := p; ; {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return p, nil
		}
		rest, dir = filepath.Join(filepath.Base(dir), rest), parent
	}
}

var utf8Mark = []byte("\xef\xbb\xbf")
