package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// refuseLinks returns an error when writing one of the files would follow a link that sits in the scanned folder:
// code from someone else could point a report at any file of the user
func refuseLinks(root string, files ...string) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	for _, file := range files {
		if file == "" {
			continue
		}
		link, err := linkInside(root, file)
		if err != nil {
			return err
		}
		if link != "" {
			return fmt.Errorf("%s is not written: %s is a link in the scanned folder. Remove it or choose another place", file, link)
		}
	}
	return nil
}

// linkInside walks the path from the top and returns the first link found in root or below; links above it are the user's own
func linkInside(root, file string) (string, error) {
	abs, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	dir := filepath.VolumeName(abs) + string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, dir), string(filepath.Separator)) {
		p := filepath.Join(dir, part)
		st, err := os.Lstat(p)
		if err != nil {
			//not there yet: nothing to follow
			return "", nil
		}
		//a Windows junction is irregular, not a symlink
		if st.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			dir = p
			continue
		}
		if rel, err := filepath.Rel(root, dir); err == nil && filepath.IsLocal(rel) {
			return p, nil
		}
		if dir, err = filepath.EvalSymlinks(p); err != nil {
			return "", nil
		}
	}
	return "", nil
}
