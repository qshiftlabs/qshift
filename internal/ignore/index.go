package ignore

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
)

const maxIndexBytes = 256 << 20

// trackedPaths reads the file list of a git index (.git/index, versions 2 to 4). It returns nil when
// the index is missing or in a form it does not know, and the matcher then works from .gitignore only.
func trackedPaths(top string) map[string]bool {
	p := filepath.Join(top, ".git", "index")
	if st, err := os.Stat(p); err != nil || st.Size() > maxIndexBytes {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil || len(data) < 12 || string(data[:4]) != "DIRC" {
		return nil
	}
	version := binary.BigEndian.Uint32(data[4:8])
	count := binary.BigEndian.Uint32(data[8:12])
	if version < 2 || version > 4 {
		return nil
	}
	out := make(map[string]bool, count)
	pos := 12
	prev := ""
	for i := uint32(0); i < count; i++ {
		start := pos
		//ctime, mtime, dev, ino, mode, uid, gid, size (40 bytes), object id (20), flags (2)
		if pos+62 > len(data) {
			return nil
		}
		flags := binary.BigEndian.Uint16(data[pos+60 : pos+62])
		pos += 62
		if version >= 3 && flags&0x4000 != 0 {
			pos += 2
		}
		if pos > len(data) {
			return nil
		}
		var name string
		if version == 4 {
			//the name drops n bytes from the end of the previous one, then adds its own
			n, w := binary.Uvarint(data[pos:])
			if w <= 0 || int(n) > len(prev) {
				return nil
			}
			pos += w
			end := bytes.IndexByte(data[pos:], 0)
			if end < 0 {
				return nil
			}
			name = prev[:len(prev)-int(n)] + string(data[pos:pos+end])
			pos += end + 1
		} else {
			end := bytes.IndexByte(data[pos:], 0)
			if end < 0 {
				return nil
			}
			name = string(data[pos : pos+end])
			//entries are padded with 1 to 8 NUL bytes to a multiple of 8
			pos = start + ((pos+end-start)/8+1)*8
		}
		out[name] = true
		prev = name
	}
	return out
}
