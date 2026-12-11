package deps

import (
	"regexp"
	"strings"
)

// Dart and Flutter packages (pub): pubspec.lock pins versions, pubspec.yaml names them
var (
	//two-space key under packages: or a dependencies section
	pubEntry   = regexp.MustCompile(`^  ([a-z][a-z0-9_]*):\s*(.*?)\s*$`)
	pubVersion = regexp.MustCompile(`^    version:\s*"?([^"\s]+)"?`)
	pubSource  = regexp.MustCompile(`^    source:\s*(\w+)`)
	pubSDK     = regexp.MustCompile(`^    sdk:`)
)

var pubSections = map[string]bool{"dependencies": true, "dev_dependencies": true, "dependency_overrides": true}

func parsePubspecLock(f *file, _ []byte) {
	in := false
	name, version, source, at := "", "", "", 0
	flush := func() {
		if name != "" && source != "sdk" {
			f.add("pub", name, version, true, true, at)
		}
		name, version, source = "", "", ""
	}
	for i, raw := range f.lines {
		if raw != "" && raw[0] != ' ' {
			flush()
			in = strings.HasPrefix(raw, "packages:")
			continue
		}
		if !in {
			continue
		}
		if m := pubEntry.FindStringSubmatch(raw); m != nil {
			flush()
			name, at = m[1], i+1
		} else if m := pubVersion.FindStringSubmatch(raw); m != nil {
			version = m[1]
		} else if m := pubSource.FindStringSubmatch(raw); m != nil {
			source = m[1]
		}
	}
	flush()
}

func parsePubspecYAML(f *file, _ []byte) {
	in := false
	for i, raw := range f.lines {
		if raw != "" && raw[0] != ' ' && raw[0] != '#' {
			in = pubSections[strings.TrimSuffix(strings.TrimSpace(raw), ":")]
			continue
		}
		if !in {
			continue
		}
		m := pubEntry.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		//flutter: {sdk: flutter} is part of the SDK, not a package
		if i+1 < len(f.lines) && pubSDK.MatchString(f.lines[i+1]) {
			continue
		}
		v := strings.Trim(m[2], `"'`)
		if strings.HasPrefix(v, "#") || v == "any" {
			v = ""
		}
		f.add("pub", m[1], v, isPlainVersion(v), false, i+1)
	}
}
