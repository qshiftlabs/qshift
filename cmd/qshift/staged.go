package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"path"
	"strings"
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
