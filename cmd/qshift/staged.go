package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/qshiftlabs/qshift/internal/walk"
)

// stagedPaths lists the files staged for the next commit (added, copied, modified, renamed), as slash
// paths relative to root, plus every folder above them.
func stagedPaths(root string) (files, dirs map[string]bool, err error) {
	cmd := exec.Command("git", "-C", root, "diff", "--cached", "--name-only", "--relative", "-z", "--diff-filter=ACMR")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("--staged needs a git repository: %s", strings.TrimSpace(stderr.String()+" "+err.Error()))
	}
	files, dirs = map[string]bool{}, map[string]bool{}
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" {
			continue
		}
		files[p] = true
		for d := path.Dir(p); d != "." && d != "/"; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	return files, dirs, nil
}

// stagedContent puts the content from the index in place of the working files that differ from it, as the commit will
// take the index. The copies go below tmp; what the walk leaves out stays out.
func stagedContent(root, tmp string, list []walk.File, staged map[string]bool, opts walk.Options) ([]walk.File, error) {
	git := func(in string, args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Stdin = strings.NewReader(in)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("--staged: %s", strings.TrimSpace(stderr.String()+" "+err.Error()))
		}
		return string(out), nil
	}
	changed, err := git("", "diff", "--name-only", "--relative", "-z")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range strings.Split(changed, "\x00") {
		if staged[n] {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return list, nil
	}
	below, err := git("", "rev-parse", "--show-prefix")
	if err != nil {
		return nil, err
	}
	if _, err := git(strings.Join(names, "\x00")+"\x00", "checkout-index", "-z", "--stdin", "--prefix="+filepath.ToSlash(tmp)+"/"); err != nil {
		return nil, err
	}
	copies, err := walk.List(filepath.Join(tmp, filepath.FromSlash(strings.TrimSpace(below))), opts)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, f := range list {
		listed[f.Rel] = true
	}
	out := slices.DeleteFunc(slices.Clone(list), func(f walk.File) bool { return slices.Contains(names, f.Rel) })
	for _, f := range copies {
		f.At = filepath.Join(root, filepath.FromSlash(f.Rel))
		//a file that is there and was left out stays out; one that is gone from the folder is in the commit still
		if _, err := os.Lstat(f.At); err == nil && !listed[f.Rel] {
			continue
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b walk.File) int { return strings.Compare(a.Rel, b.Rel) })
	return out, nil
}
