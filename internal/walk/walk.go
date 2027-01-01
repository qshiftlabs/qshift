// Package walk is the folder walk shared by the source, key file and dependency scans.
package walk

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Options control a walk.
type Options struct {
	// IgnoreDirs are folder names skipped anywhere below the root, matched case-insensitively; "*.tests" matches by suffix, "test*" by prefix,
	// VersionedDirs matches folders named after a release (curl-8.23.0, boost_1_92_0), which hold a bundled copy,
	// BundledCryptoDirs a copy of a known crypto library under its plain name (bitcoin src/secp256k1)
	// and TestVectorDirs folders of test vectors (pyca vectors, wycheproof_testvectors), told from code by content
	IgnoreDirs []string
	// Exclude skips files and folders by their slash path relative to the root. It may be called
	// from several goroutines at once.
	Exclude func(rel string, dir bool) bool
	// OnSkip is told about folders and files that could not be read; the walk goes on without them
	OnSkip func(rel string, err error)
	// OnIgnoredDir is told about each folder left out by IgnoreDirs, with its slash path; it may be
	// called from several goroutines at once
	OnIgnoredDir func(rel string)
}

// File is a regular file found by List.
type File struct {
	// Path is the file path joined to the root, Rel its slash path relative to the root
	Path, Rel string
	// At is where the file belongs when Path is a copy of it somewhere else, "" otherwise
	At    string
	Entry fs.DirEntry
}

// folders listed and files read at the same time: on network and shared folders (VM shares, SMB, NFS)
// every open and every listing waits on a round trip, so doing them one after another is slow
const parallel = 16

// List returns every regular file below root that is not ignored or excluded, sorted by Rel. Folders
// are listed several at a time. A folder that cannot be read is reported to OnSkip and left out; only
// an unreadable root is an error.
func List(root string, o Options) ([]File, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	l := &lister{o: o, ignore: map[string]bool{}, sem: make(chan struct{}, parallel)}
	for _, d := range o.IgnoreDirs {
		if d == VersionedDirs {
			l.versioned = true
		} else if d == BundledCryptoDirs {
			l.bundled = true
		} else if d == TestVectorDirs {
			l.vectors = true
		} else if strings.HasPrefix(d, "*") {
			l.suffixes = append(l.suffixes, strings.ToLower(d[1:]))
		} else if strings.HasSuffix(d, "*") {
			l.prefixes = append(l.prefixes, strings.ToLower(d[:len(d)-1]))
		} else {
			l.ignore[strings.ToLower(d)] = true
		}
	}
	l.sem <- struct{}{}
	l.Entries(root, "", entries)
	<-l.sem
	l.wg.Wait()
	sort.Slice(l.files, func(i, j int) bool { return l.files[i].Rel < l.files[j].Rel })
	sort.Slice(l.skips, func(i, j int) bool { return l.skips[i].rel < l.skips[j].rel })
	if o.OnSkip != nil {
		for _, s := range l.skips {
			o.OnSkip(s.rel, s.err)
		}
	}
	return l.files, nil
}

type skip struct {
	rel string
	err error
}

type lister struct {
	o         Options
	ignore    map[string]bool
	suffixes  []string
	prefixes  []string
	versioned bool
	bundled   bool
	vectors   bool
	sem       chan struct{}
	wg        sync.WaitGroup
	mu        sync.Mutex
	files     []File
	skips     []skip
}

func (l *lister) Dir(p, rel string) {
	defer l.wg.Done()
	l.sem <- struct{}{}
	defer func() { <-l.sem }()
	entries, err := os.ReadDir(p)
	if err != nil {
		l.mu.Lock()
		l.skips = append(l.skips, skip{rel, err})
		l.mu.Unlock()
		return
	}
	l.Entries(p, rel+"/", entries)
}

// the entries of the folder p, whose slash path below the root is prefix ("" or ending in "/")
func (l *lister) Entries(p, prefix string, entries []fs.DirEntry) {
	var found []File
	for _, d := range entries {
		rel := prefix + d.Name()
		full := filepath.Join(p, d.Name())
		if d.IsDir() {
			if l.o.Exclude != nil && l.o.Exclude(rel, true) {
				continue
			}
			if l.ignored(d.Name()) || l.vectors && TestVectorDir(full) || l.bundled && BundledCopy(full, d.Name()) {
				if l.o.OnIgnoredDir != nil {
					l.o.OnIgnoredDir(rel)
				}
				continue
			}
			l.wg.Add(1)
			go l.Dir(full, rel)
			continue
		}
		if !d.Type().IsRegular() || (l.o.Exclude != nil && l.o.Exclude(rel, false)) {
			continue
		}
		found = append(found, File{Path: full, Rel: rel, Entry: d})
	}
	l.mu.Lock()
	l.files = append(l.files, found...)
	l.mu.Unlock()
}

// Files calls fn for every regular file below root that is not ignored or excluded, in the order of
// List. A folder or file that cannot be read is reported to OnSkip and left out; only an unreadable
// root stops the walk. An error fn returns stops the walk, except a *fs.PathError (a file it could not
// read), which is reported to OnSkip.
func Files(root string, o Options, fn func(path, rel string, d fs.DirEntry) error) error {
	files, err := List(root, o)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := fn(f.Path, f.Rel, f.Entry); err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				if o.OnSkip != nil {
					o.OnSkip(f.Rel, err)
				}
				continue
			}
			return err
		}
	}
	return nil
}

// Read reads files several at a time and calls fn with each content, one call at a time and in the
// order of files. A file that cannot be read or is larger than limit bytes is reported to onSkip.
func Read(files []File, limit int64, onSkip func(rel string, err error), fn func(f File, content []byte)) {
	ReadLimits(files, func(File) int64 { return limit }, onSkip, fn)
}

// ReadLimits is Read with a limit of its own for each file
func ReadLimits(files []File, limit func(File) int64, onSkip func(rel string, err error), fn func(f File, content []byte)) {
	type result struct {
		content []byte
		err     error
	}
	results := make([]chan result, len(files))
	for i := range results {
		results[i] = make(chan result, 1)
	}
	//sem bounds both the reads running and the contents waiting for fn
	sem := make(chan struct{}, parallel)
	go func() {
		for i, f := range files {
			sem <- struct{}{}
			go func() {
				content, err := readFile(f.Path, limit(f))
				results[i] <- result{content, err}
			}()
		}
	}()
	for i, f := range files {
		r := <-results[i]
		if r.err != nil {
			if onSkip != nil {
				onSkip(f.Rel, r.err)
			}
		} else {
			fn(f, r.content)
		}
		<-sem
	}
}

func readFile(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("larger than %d MiB", limit>>20)
	}
	content, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("larger than %d MiB", limit>>20)
	}
	return content, nil
}

// Rel is the slash path of p relative to root.
func Rel(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		rel = p
	}
	return filepath.ToSlash(rel)
}

func (l *lister) ignored(name string) bool {
	lower := strings.ToLower(name)
	if l.ignore[lower] {
		return true
	}
	for _, s := range l.suffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	for _, p := range l.prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return l.versioned && versionedRe.MatchString(lower)
}

// VersionedDirs in Options.IgnoreDirs skips folders named NAME-1.2.3 or NAME_1_2_3
const VersionedDirs = "<name>-<version>"

// TestVectorDirs in Options.IgnoreDirs skips folders of known-answer test data (TestVectorDir)
const TestVectorDirs = "<test vectors>"

// CodeFile reports whether a file name is source code; the source scan sets it, it knows the languages
var CodeFile = func(name string) bool { return false }

// TestVectorName reports whether a folder name is vectors or ends in vectors (cryptography_vectors,
// wycheproof_testvectors), the names known-answer test data goes under, but also vector code
func TestVectorName(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), "vectors")
}

// TestVectorDir reports whether the folder dir, named like TestVectorName, holds test vectors and their
// tools rather than code. It decides by what is inside, as the name alone cannot tell pyca's vectors from
// Elasticsearch search/vectors or Qdrant chunked_vectors: test data when it has no code, at least as many
// data files (json, txt, pem...) as code files, or generator tools (gen_vectors, gen/, generate.ts,
// verify_x.go, sync.py)
func TestVectorDir(dir string) bool {
	if !TestVectorName(filepath.Base(dir)) {
		return false
	}
	if v, ok := vectorDirs.Load(dir); ok {
		return v.(bool)
	}
	v := testVectorContent(dir)
	vectorDirs.Store(dir, v)
	return v
}

var vectorDirs sync.Map

// files looked at in one folder; pyca's vectors has 2,575
const maxVectorFiles = 5000

var vectorTool = regexp.MustCompile(`^(gen|generate|generator|generators|regen|verify|convert|sync)([-_.]|$)`)

var testDataExts = map[string]bool{".json": true, ".gz": true, ".txt": true, ".rsp": true, ".req": true, ".fax": true,
	".sam": true, ".pem": true, ".der": true, ".crt": true, ".cer": true, ".key": true, ".bin": true, ".hex": true,
	".csv": true, ".dat": true, ".yaml": true, ".yml": true, ".ssz": true, ".snappy": true, ".cbor": true, ".tv": true}

func testVectorContent(dir string) bool {
	if vectorTool.MatchString(strings.ToLower(filepath.Base(dir))) {
		return true
	}
	var code, data, seen int
	tool := false
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		name := strings.ToLower(d.Name())
		ext := filepath.Ext(name)
		if d.IsDir() {
			tool = vectorTool.MatchString(name)
		} else if CodeFile(name) {
			code++
			tool = vectorTool.MatchString(strings.TrimSuffix(name, ext))
		} else if testDataExts[ext] {
			data++
		}
		if seen++; tool || seen >= maxVectorFiles {
			return filepath.SkipAll
		}
		return nil
	})
	return tool || code == 0 || data >= code
}

// BundledCryptoDirs in Options.IgnoreDirs skips a folder that holds a copy of a known crypto library:
// its name is one of bundledCrypto and it has that library's own files
const BundledCryptoDirs = "<bundled crypto library>"

// bundledCrypto maps folder names of crypto libraries often copied into other repos to files only their own tree has
var bundledCrypto = map[string][]string{
	"secp256k1":     {"include/secp256k1.h"},
	"libsecp256k1":  {"include/secp256k1.h"},
	"secp256k1-zkp": {"include/secp256k1.h"},
	"secp256k1_zkp": {"include/secp256k1.h"},
	"openssl":       {"ssl/ssl_lib.c", "crypto/evp"},
	"libressl":      {"ssl/ssl_lib.c", "crypto/evp"},
	"boringssl":     {"ssl/ssl_lib.cc", "crypto/evp"},
	"mbedtls":       {"include/mbedtls/ssl.h"},
	"wolfssl":       {"wolfcrypt/src", "wolfssl/ssl.h"},
	"libsodium":     {"src/libsodium/include/sodium.h"},
}

// BundledCopy reports whether the folder p, named name, is a copy of a known crypto library.
func BundledCopy(p, name string) bool {
	markers, ok := bundledCrypto[strings.ToLower(name)]
	if !ok {
		return false
	}
	for _, m := range markers {
		if _, err := os.Stat(filepath.Join(p, filepath.FromSlash(m))); err != nil {
			return false
		}
	}
	return true
}

var versionedRe = regexp.MustCompile(`^[a-z][a-z0-9+]*([-_.][a-z][a-z0-9+]*)*[-_]v?\d+([._]\d+)+([-.]?(rc|alpha|beta|p)\d*)?$`)
