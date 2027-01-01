package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type tfile struct {
	name, body, link string
	typ              byte
}

func tarOf(t *testing.T, files []tfile) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range files {
		typ := f.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: f.name, Typeflag: typ, Mode: 0o644, Size: int64(len(f.body)), Linkname: f.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(f.body))
		}
	}
	tw.Close()
	return b.Bytes()
}

func gz(b []byte) []byte {
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	w.Write(b)
	w.Close()
	return o.Bytes()
}

var layer1 = []tfile{
	{name: "app/main.py", body: "import hashlib\n"},
	{name: "app/old.py", body: "old\n"},
	{name: "app/cache/a.txt", body: "a\n"},
	{name: "usr/lib/python3/x.py", body: "system\n"},
	{name: "usr/local/bin/entry.sh", body: "#!/bin/sh\n"},
	{name: "usr/local/lib/python3.12/hashlib.py", body: "stdlib\n"},
	{name: "var/lib/dpkg/status", body: "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n"},
	{name: "etc/ssl/certs/ca-certificates.crt", body: "bundle\n"},
	{name: "../../escape.txt", body: "x\n"},
	{name: "app/link", typ: tar.TypeSymlink, link: "/etc/passwd"},
	{name: "app/hard", typ: tar.TypeLink, link: "app/main.py"},
}

var layer2 = []tfile{
	{name: "app/.wh.old.py"},
	{name: "app/cache/.wh..wh..opq"},
	{name: "app/cache/b.txt", body: "b\n"},
	{name: "app/new.py", body: "new\n"},
}

func check(t *testing.T, dir string) {
	t.Helper()
	want := map[string]string{"app/main.py": "import hashlib\n", "app/new.py": "new\n", "app/cache/b.txt": "b\n", "app/hard": "import hashlib\n",
		"usr/local/bin/entry.sh": "#!/bin/sh\n", "escape.txt": "x\n"}
	for p, body := range want {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil || string(got) != body {
			t.Errorf("%s: %q %v", p, got, err)
		}
	}
	if _, err := os.ReadFile(filepath.Join(dir, "var", "lib", "dpkg", "status")); err != nil {
		t.Errorf("dpkg status not kept: %v", err)
	}
	for _, p := range []string{"app/old.py", "app/cache/a.txt", "usr/lib/python3/x.py", "usr/local/lib/python3.12/hashlib.py", "etc/ssl/certs/ca-certificates.crt", "app/link"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); err == nil {
			t.Errorf("%s should not be there", p)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.txt")); err == nil {
		t.Error("a file left the folder")
	}
}

func TestDockerSave(t *testing.T) {
	m, _ := json.Marshal([]map[string]any{{"Config": "c.json", "RepoTags": []string{"demo:1"}, "Layers": []string{"l1/layer.tar", "l2/layer.tar"}}})
	outer := tarOf(t, []tfile{{name: "manifest.json", body: string(m)}, {name: "c.json", body: `{"config":{"Env":["PATH=/usr/bin","GODEBUG=tlsmlkem=0"],"Entrypoint":["/app/server"],"Cmd":["--port","8443"]}}`},
		{name: "l1/layer.tar", body: string(tarOf(t, layer1))}, {name: "l2/layer.tar", body: string(gz(tarOf(t, layer2)))}})
	for _, zip := range []bool{false, true} {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "img.tar")
		data := outer
		if zip {
			data = gz(outer)
		}
		os.WriteFile(p, data, 0o644)
		if !IsArchive(p) {
			t.Fatal("not seen as an image")
		}
		dest := filepath.Join(tmp, "root")
		os.Mkdir(dest, 0o755)
		info, err := Unpack(p, dest)
		if err != nil {
			t.Fatal(err)
		}
		if info.Layers != 2 || len(info.Tags) != 1 || info.Tags[0] != "demo:1" {
			t.Errorf("info %+v", info)
		}
		check(t, dest)
		settings(t, dest, info)
	}
}

const settingsText = "PATH=/usr/bin\nGODEBUG=tlsmlkem=0\n/app/server\n--port 8443\n"

func settings(t *testing.T, dir string, info *Info) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if err != nil || string(got) != settingsText || info.Settings != 4 {
		t.Errorf("image settings %q %v %d", got, err, info.Settings)
	}
}

func TestOCIArchive(t *testing.T) {
	blobs := map[string][]byte{}
	put := func(b []byte) string {
		s := sha256.Sum256(b)
		d := hex.EncodeToString(s[:])
		blobs[d] = b
		return "sha256:" + d
	}
	l1, l2 := put(gz(tarOf(t, layer1))), put(tarOf(t, layer2))
	cd := put([]byte(`{"config":{"Env":["PATH=/usr/bin","GODEBUG=tlsmlkem=0"],"Entrypoint":["/app/server"],"Cmd":["--port","8443"]}}`))
	man, _ := json.Marshal(map[string]any{"config": map[string]string{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd}, "layers": []map[string]string{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l1},
		{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": l2}}})
	md := put(man)
	idx, _ := json.Marshal(map[string]any{"manifests": []map[string]any{
		{"digest": md, "platform": map[string]string{"os": "linux", "architecture": "amd64"}, "annotations": map[string]string{"org.opencontainers.image.ref.name": "demo:2"}}}})
	files := []tfile{{name: "oci-layout", body: `{"imageLayoutVersion":"1.0.0"}`}, {name: "index.json", body: string(idx)}}
	for d, b := range blobs {
		files = append(files, tfile{name: "blobs/sha256/" + d, body: string(b)})
	}
	tmp := t.TempDir()
	p := filepath.Join(tmp, "img.tar")
	os.WriteFile(p, tarOf(t, files), 0o644)
	dest := filepath.Join(tmp, "root")
	os.Mkdir(dest, 0o755)
	info, err := Unpack(p, dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Layers != 2 || len(info.Tags) != 1 || info.Tags[0] != "demo:2" {
		t.Errorf("info %+v", info)
	}
	check(t, dest)
	settings(t, dest, info)
}

func TestNotAnImage(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "src.tar")
	os.WriteFile(p, tarOf(t, []tfile{{name: "main.go", body: "package main\n"}}), 0o644)
	if IsArchive(p) {
		t.Error("a plain tar is not an image")
	}
	os.WriteFile(p, []byte("not a tar at all"), 0o644)
	if IsArchive(p) {
		t.Error("text is not an image")
	}
}

func TestKeep(t *testing.T) {
	for rel, want := range map[string]bool{"app/a.py": true, "etc/nginx/nginx.conf": true, "etc/ssh/ssh_host_rsa_key": true, "opt/x/y.go": true,
		"usr/bin/ls": false, "usr/local/bin/x.sh": true, "usr/local/lib/node_modules/a.js": false, "usr/src/app/a.js": true,
		"var/www/html/index.php": true, "var/log/x": false, "lib/apk/db/installed": true, "lib/x.so": false,
		"var/lib/dpkg/status.d/openssl": true, "etc/ssl/certs/x.pem": false, "etc/apk/keys/a.rsa.pub": false} {
		if Keep(rel) != want {
			t.Errorf("Keep(%s) = %v", rel, !want)
		}
	}
}

// further images of an archive are named, code of Lambda images and the package list of Wolfi are kept
func TestSeveralImages(t *testing.T) {
	m, _ := json.Marshal([]map[string]any{{"RepoTags": []string{"a:1"}, "Layers": []string{"l1/layer.tar"}}, {"RepoTags": []string{"b:2"}, "Layers": []string{"l1/layer.tar"}}})
	layer := tarOf(t, []tfile{{name: "var/task/a.py", body: "x"}, {name: "usr/app/b.js", body: "x"}, {name: "usr/lib/apk/db/installed", body: "P:libssl3\n"}, {name: "usr/lib/x.py", body: "x"}})
	tmp := t.TempDir()
	p := filepath.Join(tmp, "img.tar")
	os.WriteFile(p, tarOf(t, []tfile{{name: "manifest.json", body: string(m)}, {name: "l1/layer.tar", body: string(layer)}}), 0o644)
	dest := filepath.Join(tmp, "root")
	os.Mkdir(dest, 0o755)
	info, err := Unpack(p, dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Others) != 1 || info.Others[0] != "b:2" || !info.Packages {
		t.Errorf("info %+v", info)
	}
	for name, want := range map[string]bool{"var/task/a.py": true, "usr/app/b.js": true, "usr/lib/apk/db/installed": true, "usr/lib/x.py": false} {
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(name))); (err == nil) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
