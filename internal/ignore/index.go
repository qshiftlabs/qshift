package ignore

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxIndexBytes = 256 << 20

// gitDirs returns the folder with the index of the repository at top and the one it shares with its other
// worktrees: in a worktree or a submodule .git is a file that names the folder (gitdir: ../.git/modules/x).
func gitDirs(top string) (dir, common string) {
	dir = filepath.Join(top, ".git")
	if st, err := os.Stat(dir); err == nil && !st.IsDir() {
		data, err := os.ReadFile(dir)
		to, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
		if err != nil || !ok {
			return dir, dir
		}
		dir = filepath.FromSlash(strings.TrimSpace(to))
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(top, dir)
		}
	}
	common = dir
	if data, err := os.ReadFile(filepath.Join(dir, "commondir")); err == nil {
		common = filepath.FromSlash(strings.TrimSpace(string(data)))
		if !filepath.IsAbs(common) {
			common = filepath.Join(dir, common)
		}
	}
	return dir, common
}

var sha256Repo = regexp.MustCompile(`(?im)^\s*objectformat\s*=\s*sha256\s*$`)

// trackedPaths reads the file list of a git index (versions 2 to 4, also split ones). It returns nil when
// the index is missing or in a form it does not know, and the matcher then works from .gitignore only.
func trackedPaths(top string) map[string]bool {
	dir, common := gitDirs(top)
	hash := 20
	if cfg, err := os.ReadFile(filepath.Join(common, "config")); err == nil && sha256Repo.Match(cfg) {
		hash = 32
	}
	out := map[string]bool{}
	shared, ok := readIndex(filepath.Join(dir, "index"), hash, out)
	if !ok {
		return nil
	}
	if shared != "" {
		//a split index keeps most entries in a file of its own; one removed since then only keeps a file in the scan
		if _, ok := readIndex(filepath.Join(dir, "sharedindex."+shared), hash, out); !ok {
			return nil
		}
	}
	return out
}

// readIndex adds the paths of an index file to out and returns the name of the index it is split from, if any
func readIndex(p string, hash int, out map[string]bool) (shared string, ok bool) {
	if st, err := os.Stat(p); err != nil || st.Size() > maxIndexBytes {
		return "", false
	}
	data, err := os.ReadFile(p)
	if err != nil || len(data) < 12 || string(data[:4]) != "DIRC" {
		return "", false
	}
	version := binary.BigEndian.Uint32(data[4:8])
	count := binary.BigEndian.Uint32(data[8:12])
	if version < 2 || version > 4 {
		return "", false
	}
	pos := 12
	prev := ""
	for i := uint32(0); i < count; i++ {
		start := pos
		//ctime, mtime, dev, ino, mode, uid, gid, size (40 bytes), object id (20 or 32), flags (2)
		fixed := 40 + hash + 2
		if pos+fixed > len(data) {
			return "", false
		}
		flags := binary.BigEndian.Uint16(data[pos+fixed-2 : pos+fixed])
		pos += fixed
		if version >= 3 && flags&0x4000 != 0 {
			pos += 2
		}
		if pos > len(data) {
			return "", false
		}
		var name string
		if version == 4 {
			//the name drops n bytes from the end of the previous one, then adds its own
			n, w := offsetVarint(data[pos:])
			if w <= 0 || n > len(prev) {
				return "", false
			}
			pos += w
			end := bytes.IndexByte(data[pos:], 0)
			if end < 0 {
				return "", false
			}
			name = prev[:len(prev)-n] + string(data[pos:pos+end])
			pos += end + 1
		} else {
			end := bytes.IndexByte(data[pos:], 0)
			if end < 0 {
				return "", false
			}
			name = string(data[pos : pos+end])
			//entries are padded with 1 to 8 NUL bytes to a multiple of 8
			pos = start + ((pos+end-start)/8+1)*8
		}
		//entries of a split index that replace a shared one have no name
		if name != "" {
			out[name] = true
		}
		prev = name
	}
	//extensions: a name of 4 letters, a size, the data; the checksum of the file ends it
	for pos+8 <= len(data)-hash {
		size := int(binary.BigEndian.Uint32(data[pos+4 : pos+8]))
		if size < 0 || pos+8+size > len(data) {
			break
		}
		if string(data[pos:pos+4]) == "link" && size >= hash {
			if id := hex.EncodeToString(data[pos+8 : pos+8+hash]); strings.Trim(id, "0") != "" {
				shared = id
			}
		}
		pos += 8 + size
	}
	return shared, true
}

// offsetVarint reads a number the way git writes offsets: high bits first, one added for each byte that follows
func offsetVarint(b []byte) (n, width int) {
	for i, c := range b {
		if i > 4 {
			return 0, 0
		}
		n = n<<7 | int(c&0x7f)
		if c&0x80 == 0 {
			return n, i + 1
		}
		n++
	}
	return 0, 0
}
