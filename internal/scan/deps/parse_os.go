package deps

import (
	"path"
	"strings"
)

// osEcosystems are the package lists of a Linux system (a container image or a root file system):
// the distribution keeps its own fixes in these builds, so their versions say nothing about end of
// support, and code never imports them by name
var osEcosystems = map[string]bool{"deb": true, "apk": true}

// osPackageFile reports the dpkg and apk databases of an installed system
func osPackageFile(rel string) parser {
	rel = "/" + rel
	switch {
	case strings.HasSuffix(rel, "/var/lib/dpkg/status"):
		return parseDpkgStatus
	//distroless images keep one file per package
	case strings.HasSuffix(path.Dir(rel), "/var/lib/dpkg/status.d") && !strings.Contains(path.Base(rel), "."):
		return parseDpkgStatus
	case strings.HasSuffix(rel, "/lib/apk/db/installed"):
		return parseApkInstalled
	}
	return nil
}

// parseDpkgStatus reads the installed packages of a Debian or Ubuntu system
func parseDpkgStatus(f *file, content []byte) {
	var name, version, status string
	line := 0
	flush := func() {
		if name != "" && version != "" && (status == "" || strings.HasSuffix(status, " installed")) {
			f.addOS("deb", name, version, debUpstream(version), line)
		}
		name, version, status, line = "", "", "", 0
	}
	for i, l := range f.lines {
		if strings.TrimSpace(l) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok || strings.HasPrefix(l, " ") {
			continue
		}
		switch k {
		case "Package":
			name, line = strings.TrimSpace(v), i+1
		case "Version":
			version = strings.TrimSpace(v)
		case "Status":
			status = strings.TrimSpace(v)
		}
	}
	flush()
}

// parseApkInstalled reads the installed packages of an Alpine system
func parseApkInstalled(f *file, content []byte) {
	var name, version string
	line := 0
	flush := func() {
		if name != "" && version != "" {
			up := version
			if i := strings.LastIndex(up, "-r"); i > 0 {
				up = up[:i]
			}
			f.addOS("apk", name, version, up, line)
		}
		name, version, line = "", "", 0
	}
	for i, l := range f.lines {
		switch {
		case strings.TrimSpace(l) == "":
			flush()
		case strings.HasPrefix(l, "P:"):
			name, line = strings.TrimSpace(l[2:]), i+1
		case strings.HasPrefix(l, "V:"):
			version = strings.TrimSpace(l[2:])
		}
	}
	flush()
}

// debUpstream is the version the software's own project released: "1:9.2p1-2+deb12u3" gives "9.2p1"
func debUpstream(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		v = rest
	}
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	return v
}

// addOS adds an installed system package; full is the distribution's version, shown in the snippet
func (f *file) addOS(eco, name, full, upstream string, line int) {
	//only the numbers count: "9.2p1" and Alpine's "10.0_p1" are 9.2 and 10.0
	if m := numPart.FindStringSubmatch(upstream); m != nil {
		upstream = m[1]
	}
	f.deps = append(f.deps, dep{eco: eco, name: name, version: upstream, exact: true, lock: true, line: line, text: name + " " + full + " (installed)"})
}
