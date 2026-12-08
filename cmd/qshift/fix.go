package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/qshiftlabs/qshift/internal/config"
	"github.com/qshiftlabs/qshift/internal/fix"
	"github.com/qshiftlabs/qshift/internal/ignore"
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
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return exitError
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(stderr, "--format must be text or json")
		return exitError
	}
	root := "."
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "give one folder")
		return exitError
	} else if len(pos) == 1 {
		root = pos[0]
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
		if source.LanguageOf(f.Rel) != "conf" || !f.Entry.Type().IsRegular() {
			continue
		}
		info, err := f.Entry.Info()
		if err != nil || info.Size() > maxConfigBytes {
			continue
		}
		content, err := os.ReadFile(f.Path)
		if err != nil {
			continue
		}
		r := fix.Config(filepath.ToSlash(f.Rel), content, set, fix.Options{OpenSSL35: *openssl35})
		out.Manual = append(out.Manual, r.Manual...)
		if len(r.Changes) == 0 {
			continue
		}
		files++
		out.Changes = append(out.Changes, r.Changes...)
		writes = append(writes, pending{f.Path, f.Rel, content, r.Content, info.Mode().Perm()})
	}
	if *write {
		//every copy is made before the first file changes
		if *backup != "" {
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
		for _, w := range writes {
			if err := os.WriteFile(w.path, w.new, w.mode); err != nil {
				fmt.Fprintln(stderr, err)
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
		fmt.Fprintln(stdout, "\nbefore the changed configs go live:")
		for _, c := range out.Checklist {
			fmt.Fprintf(stdout, "  - %s\n", c)
		}
	}
	return exitOK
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
	a, err1 := filepath.Abs(dir)
	b, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return true
	}
	rel, err := filepath.Rel(a, b)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
