// Package image unpacks a container image saved with docker save or podman save (Docker or OCI
// archive) into a folder, layer over layer, keeping only the parts a scan reads.
package image

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	//files bigger than this are binaries or data, not code or package lists
	maxFileBytes = 32 << 20
	maxTotal     = 4 << 30
	maxEntries   = 2000000
	maxJSONBytes = 4 << 20
)

// Info describes the unpacked image
type Info struct {
	Tags   []string
	Layers int
	// Skipped counts files left out: system folders, links, devices and too big files
	Skipped int
	// NotWritten are files the local file system refused (names Windows does not allow)
	NotWritten int
	// RPM is set when the image has an rpm database, which is not read
	RPM bool
	// Settings counts the environment, entrypoint and command lines of the image config written to ConfigFile
	Settings int
	// Others are further images of the archive, which are not scanned
	Others []string
	// Packages is set when a package list was found
	Packages bool
}

// ConfigFile is written at the top of the unpacked image with the image config's environment (one
// NAME=value line each), entrypoint and command, so the scans that read .env files see them
const ConfigFile = "[image config].env"

// IsArchive reports whether the file is a saved container image: a tar (or gzipped tar) with a
// manifest.json or an OCI index.json at its top
func IsArchive(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	r, err := maybeGzip(bufio.NewReader(f))
	if err != nil {
		return false
	}
	tr := tar.NewReader(r)
	for i := 0; i < 10000; i++ {
		h, err := tr.Next()
		if err != nil {
			return false
		}
		if n := strings.TrimPrefix(h.Name, "./"); n == "manifest.json" || n == "index.json" {
			return true
		}
	}
	return false
}

func maybeGzip(r *bufio.Reader) (io.Reader, error) {
	if b, err := r.Peek(2); err == nil && b[0] == 0x1f && b[1] == 0x8b {
		return gzip.NewReader(r)
	}
	return r, nil
}

// entry is where a file of the outer archive sits in it
type entry struct{ off, size int64 }

// Unpack writes the image's file system into dest (an empty folder)
func Unpack(archive, dest string) (*Info, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	//a gzipped archive is unpacked once to a plain tar next to dest, so its layers can be read in any order
	if b := make([]byte, 2); readFull(f, b) && b[0] == 0x1f && b[1] == 0x8b {
		f.Seek(0, io.SeekStart)
		zr, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		plain, err := os.CreateTemp(filepath.Dir(dest), "image-*.tar")
		if err != nil {
			return nil, err
		}
		defer os.Remove(plain.Name())
		defer plain.Close()
		if _, err := io.Copy(plain, io.LimitReader(zr, maxTotal+1)); err != nil {
			return nil, fmt.Errorf("%s: %w", archive, err)
		}
		f = plain
	}
	f.Seek(0, io.SeekStart)
	idx, err := index(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", archive, err)
	}
	layers, tags, config, others, err := layerList(f, idx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", archive, err)
	}
	info := &Info{Tags: tags, Layers: len(layers), Others: others}
	u := &unpacker{dest: dest, info: info}
	for _, l := range layers {
		e, ok := idx[l]
		if !ok {
			return nil, fmt.Errorf("%s: layer %s is not in the archive", archive, l)
		}
		if err := u.layer(io.NewSectionReader(f, e.off, e.size)); err != nil {
			return nil, fmt.Errorf("%s: layer %s: %w", archive, l, err)
		}
	}
	if config != "" {
		if err := writeSettings(f, idx, config, dest, info); err != nil {
			return nil, fmt.Errorf("%s: %w", archive, err)
		}
	}
	return info, nil
}

func readFull(r io.Reader, b []byte) bool {
	_, err := io.ReadFull(r, b)
	return err == nil
}

// countReader tells how far the tar reader has read, which is where a file's data starts after Next
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

// index lists the regular files of the outer archive with their place in it
func index(f *os.File) (map[string]entry, error) {
	cr := &countReader{r: f}
	tr := tar.NewReader(cr)
	out := map[string]entry{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			out[path.Clean(strings.TrimPrefix(h.Name, "./"))] = entry{cr.n, h.Size}
		}
		if len(out) > maxEntries {
			return nil, errors.New("too many files")
		}
	}
	return out, nil
}

func readJSON(f *os.File, idx map[string]entry, name string, v any) error {
	e, ok := idx[name]
	if !ok {
		return fmt.Errorf("%s is missing", name)
	}
	if e.size > maxJSONBytes {
		return fmt.Errorf("%s is too big", name)
	}
	return json.NewDecoder(io.NewSectionReader(f, e.off, e.size)).Decode(v)
}

// writeSettings writes the environment, entrypoint and command of the image config to ConfigFile;
// an image whose own files already have that name keeps it
func writeSettings(f *os.File, idx map[string]entry, config, dest string, info *Info) error {
	var c struct {
		Config struct {
			Env, Entrypoint, Cmd []string
		} `json:"config"`
	}
	if _, ok := idx[config]; !ok {
		return nil
	}
	if err := readJSON(f, idx, config, &c); err != nil {
		return err
	}
	var lines []string
	for _, e := range c.Config.Env {
		lines = append(lines, strings.ReplaceAll(e, "\n", " "))
	}
	for _, cmd := range [][]string{c.Config.Entrypoint, c.Config.Cmd} {
		if len(cmd) > 0 {
			lines = append(lines, strings.ReplaceAll(strings.Join(cmd, " "), "\n", " "))
		}
	}
	p := filepath.Join(dest, ConfigFile)
	if _, err := os.Lstat(p); len(lines) == 0 || err == nil {
		return nil
	}
	info.Settings = len(lines)
	return os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// layerList reads the layer order and the config file from manifest.json (docker save) or index.json (OCI)
func layerList(f *os.File, idx map[string]entry) (layers, tags []string, config string, others []string, err error) {
	if _, ok := idx["manifest.json"]; ok {
		var m []struct {
			Config   string
			RepoTags []string
			Layers   []string
		}
		if err := readJSON(f, idx, "manifest.json", &m); err != nil {
			return nil, nil, "", nil, err
		}
		if len(m) == 0 {
			return nil, nil, "", nil, errors.New("manifest.json lists no image")
		}
		for _, l := range m[0].Layers {
			layers = append(layers, path.Clean(l))
		}
		if m[0].Config != "" {
			config = path.Clean(m[0].Config)
		}
		for _, other := range m[1:] {
			name := "without a name"
			if len(other.RepoTags) > 0 {
				name = other.RepoTags[0]
			}
			others = append(others, name)
		}
		return layers, m[0].RepoTags, config, others, nil
	}
	type desc struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Annotations map[string]string `json:"annotations"`
		Platform    *struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	}
	var ix struct {
		Manifests []desc `json:"manifests"`
		Config    desc   `json:"config"`
		Layers    []desc `json:"layers"`
	}
	if err := readJSON(f, idx, "index.json", &ix); err != nil {
		return nil, nil, "", nil, errors.New("not a saved container image: no manifest.json or index.json")
	}
	//an index can point to another index (several platforms); take linux/amd64, else the first
	for depth := 0; depth < 4; depth++ {
		if len(ix.Layers) > 0 {
			for _, l := range ix.Layers {
				if strings.Contains(l.MediaType, "zstd") {
					return nil, nil, "", nil, errors.New("zstd compressed layers are not supported: save the image with gzip layers")
				}
				layers = append(layers, blob(l.Digest))
			}
			if ix.Config.Digest != "" {
				config = blob(ix.Config.Digest)
			}
			return layers, tags, config, others, nil
		}
		if len(ix.Manifests) == 0 {
			break
		}
		pick := ix.Manifests[0]
		for _, m := range ix.Manifests {
			if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
				pick = m
				break
			}
		}
		//the platforms of one image share its name, other images have their own
		const refName = "org.opencontainers.image.ref.name"
		for _, m := range ix.Manifests {
			if n := m.Annotations[refName]; n != "" && n != pick.Annotations[refName] {
				others = append(others, n)
			}
		}
		if t := pick.Annotations["org.opencontainers.image.ref.name"]; t != "" && tags == nil {
			tags = []string{t}
		}
		next := ix
		next.Manifests, next.Config, next.Layers = nil, desc{}, nil
		if err := readJSON(f, idx, blob(pick.Digest), &next); err != nil {
			return nil, nil, "", nil, err
		}
		ix = next
	}
	return nil, nil, "", nil, errors.New("index.json leads to no layers")
}

func blob(digest string) string {
	alg, hex, _ := strings.Cut(digest, ":")
	return path.Join("blobs", alg, hex)
}

type unpacker struct {
	dest    string
	info    *Info
	written int64
	entries int
}

// layer applies one layer: its files over the earlier ones, with the whiteout files deleting
func (u *unpacker) layer(r io.Reader) error {
	zr, err := maybeGzip(bufio.NewReader(r))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if u.entries++; u.entries > maxEntries {
			return errors.New("too many files")
		}
		rel, ok := cleanRel(h.Name)
		if !ok {
			continue
		}
		dir, base := path.Split(rel)
		if base == ".wh..wh..opq" {
			u.clearDir(strings.TrimSuffix(dir, "/"))
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			u.remove(dir + strings.TrimPrefix(base, ".wh."))
			continue
		}
		if rel == "var/lib/rpm" || strings.HasPrefix(rel, "var/lib/rpm/") || strings.HasPrefix(rel, "usr/lib/sysimage/rpm/") {
			u.info.RPM = true
		}
		switch h.Typeflag {
		case tar.TypeDir:
			//folders come with the files kept in them
		case tar.TypeReg:
			if strings.HasPrefix(rel, "var/lib/dpkg/status") || strings.HasSuffix(rel, "lib/apk/db/installed") {
				u.info.Packages = true
			}
			if !Keep(rel) || h.Size > maxFileBytes {
				u.info.Skipped++
				continue
			}
			if u.written+h.Size > maxTotal {
				return errors.New("image is too big to unpack")
			}
			u.write(rel, tr, h.Size)
		case tar.TypeLink:
			//a hard link to a file kept from this or an earlier layer gets its own copy
			target, ok := cleanRel(h.Linkname)
			if !ok || !Keep(rel) {
				u.info.Skipped++
				continue
			}
			src, err := os.Open(u.full(target))
			if err != nil {
				u.info.Skipped++
				continue
			}
			st, _ := src.Stat()
			if st != nil && st.Mode().IsRegular() {
				u.write(rel, src, st.Size())
			}
			src.Close()
		default:
			//symbolic links, devices and pipes are not followed or made
			u.info.Skipped++
		}
	}
}

// cleanRel makes a layer path relative and refuses one that leaves the root
func cleanRel(name string) (string, bool) {
	p := path.Clean("/" + strings.ReplaceAll(name, "\\", "/"))
	if p == "/" {
		return "", false
	}
	return p[1:], true
}

func (u *unpacker) full(rel string) string {
	return filepath.Join(u.dest, filepath.FromSlash(rel))
}

func (u *unpacker) write(rel string, r io.Reader, size int64) {
	p := u.full(rel)
	//an earlier layer may have a file where this one has a folder, or the other way round
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		u.fixParents(rel)
		if os.MkdirAll(filepath.Dir(p), 0o755) != nil {
			u.info.NotWritten++
			return
		}
	}
	if st, err := os.Lstat(p); err == nil && st.IsDir() {
		os.RemoveAll(p)
	}
	out, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		u.info.NotWritten++
		return
	}
	n, _ := io.Copy(out, io.LimitReader(r, size))
	out.Close()
	u.written += n
}

// fixParents removes files that stand where rel needs folders
func (u *unpacker) fixParents(rel string) {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		p := u.full(strings.Join(parts[:i], "/"))
		if st, err := os.Lstat(p); err == nil && !st.IsDir() {
			os.Remove(p)
			return
		}
	}
}

func (u *unpacker) remove(rel string) {
	if rel, ok := cleanRel(rel); ok {
		os.RemoveAll(u.full(rel))
	}
}

func (u *unpacker) clearDir(rel string) {
	rel, ok := cleanRel(rel)
	if !ok {
		return
	}
	entries, err := os.ReadDir(u.full(rel))
	if err != nil {
		return
	}
	for _, e := range entries {
		os.RemoveAll(filepath.Join(u.full(rel), e.Name()))
	}
}

// system folders hold the distribution's own files: their crypto shows as the installed packages
var (
	skipTop = map[string]bool{"bin": true, "sbin": true, "lib": true, "lib32": true, "lib64": true, "libx32": true, "boot": true,
		"dev": true, "proc": true, "sys": true, "run": true, "tmp": true, "mnt": true, "media": true, "usr": true, "var": true}
	keepUnder = []string{"usr/local/", "usr/src/", "var/www/", "var/lib/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed",
		//code of AWS Lambda images and of older Node images
		"var/task/", "var/lang/", "var/runtime/", "usr/app/"}
	//the distribution's CA bundle and package signing keys are the same in every image
	skipUnder = []string{"usr/local/lib/", "usr/local/include/", "usr/local/share/", "usr/local/go/", "usr/local/man/",
		"etc/ssl/certs/", "etc/pki/ca-trust/", "etc/pki/tls/certs/", "etc/ca-certificates/", "etc/ssl/cert.pem",
		"etc/apk/keys/", "etc/apt/trusted.gpg.d/", "etc/apt/keyrings/", "etc/pki/rpm-gpg/"}
)

// Keep reports whether a file of the image is unpacked: everything outside the system folders,
// plus the package lists, /usr/local (without its libraries), /usr/src and /var/www
func Keep(rel string) bool {
	for _, s := range skipUnder {
		if strings.HasPrefix(rel, s) {
			return false
		}
	}
	top, _, _ := strings.Cut(rel, "/")
	if !skipTop[top] {
		return true
	}
	for _, k := range keepUnder {
		if strings.HasPrefix(rel, k) {
			return true
		}
	}
	return false
}
