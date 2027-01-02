package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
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
// take the index. The copies go below tmp; what the walk leaves out stays out. index maps the build files that
// differ, staged or not, to their copy ("" for one that is not in the index): modules read versions from them.
func stagedContent(root, tmp string, list []walk.File, staged map[string]bool, opts walk.Options) (out []walk.File, index map[string]string, err error) {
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
		return nil, nil, err
	}
	index = map[string]string{}
	at := func(n string) string { return filepath.ToSlash(filepath.Join(root, filepath.FromSlash(n))) }
	untracked, err := git("", "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, nil, err
	}
	for _, n := range strings.Split(untracked, "\x00") {
		if buildFile.MatchString(n) {
			index[at(n)] = ""
		}
	}
	//a file with an open merge conflict has no one content in the index
	unmerged, err := git("", "diff", "--name-only", "--relative", "-z", "--diff-filter=U")
	if err != nil {
		return nil, nil, err
	}
	conflict := map[string]bool{}
	for _, n := range strings.Split(unmerged, "\x00") {
		conflict[n] = true
	}
	var names []string
	for _, n := range strings.Split(changed, "\x00") {
		if !conflict[n] && !slices.Contains(names, n) && (staged[n] || buildFile.MatchString(n)) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return list, index, nil
	}
	below, err := git("", "rev-parse", "--show-prefix")
	if err != nil {
		return nil, nil, err
	}
	if _, err := git(strings.Join(names, "\x00")+"\x00", "checkout-index", "-z", "--stdin", "--prefix="+filepath.ToSlash(tmp)+"/"); err != nil {
		return nil, nil, err
	}
	copyRoot := filepath.Join(tmp, filepath.FromSlash(strings.TrimRight(below, "\r\n")))
	for _, n := range names {
		if buildFile.MatchString(n) {
			index[at(n)] = filepath.Join(copyRoot, filepath.FromSlash(n))
		}
	}
	//whether a folder holds test vectors shows in the folder itself, not in a few copies
	vectors := slices.Contains(opts.IgnoreDirs, walk.TestVectorDirs)
	opts.IgnoreDirs = slices.DeleteFunc(slices.Clone(opts.IgnoreDirs), func(d string) bool { return d == walk.TestVectorDirs })
	copies, err := walk.List(copyRoot, opts)
	if err != nil {
		return nil, nil, err
	}
	listed := map[string]bool{}
	for _, f := range list {
		listed[f.Rel] = true
	}
	out = slices.DeleteFunc(slices.Clone(list), func(f walk.File) bool { return staged[f.Rel] && slices.Contains(names, f.Rel) })
	for _, f := range copies {
		if !staged[f.Rel] {
			continue
		}
		f.At = filepath.Join(root, filepath.FromSlash(f.Rel))
		//a file that is there and was left out stays out; one that is gone from the folder is in the commit still
		if _, err := os.Lstat(f.At); err == nil && !listed[f.Rel] || err != nil && vectors && inVectorDir(root, f.Rel) {
			continue
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b walk.File) int { return strings.Compare(a.Rel, b.Rel) })
	return out, index, nil
}

// buildFile matches the files modules take versions from, above them
var buildFile = regexp.MustCompile(`(?i)(?:^|/)(?:pom\.xml|gradle\.properties|[^/]+\.gradle(?:\.kts)?|[^/]+\.props)$`)

func inVectorDir(root, rel string) bool {
	//a folder with code is none, and one that is gone cannot be told
	if walk.CodeFile(path.Base(rel)) {
		return false
	}
	for d := path.Dir(rel); d != "." && d != "/"; d = path.Dir(d) {
		dir := filepath.Join(root, filepath.FromSlash(d))
		if _, err := os.Stat(dir); err == nil && walk.TestVectorDir(dir) {
			return true
		}
	}
	return false
}
