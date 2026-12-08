package deps

import (
	"bytes"
	"encoding/xml"
	"os"
	"path"
	"regexp"
	"strings"
)

// xmlLine is the 1-based line of the element the decoder just returned
func xmlLine(f *file, content []byte, dec *xml.Decoder) int {
	return f.lineAt(content, int(dec.InputOffset()))
}

func parsePom(f *file, content []byte) {
	type pomDep struct {
		group, artifact, version string
		line                     int
	}
	props := map[string]string{}
	var deps []pomDep
	var stack []string
	var cur *pomDep
	var text strings.Builder
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
			if t.Name.Local == "dependency" {
				cur = &pomDep{line: xmlLine(f, content, dec)}
			}
			if t.Name.Local == "artifactId" && cur != nil {
				cur.line = xmlLine(f, content, dec)
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			name := t.Name.Local
			val := strings.TrimSpace(text.String())
			parent := ""
			if len(stack) >= 2 {
				parent = stack[len(stack)-2]
			}
			switch {
			case parent == "properties":
				props[name] = val
			case parent == "project" && name == "version":
				props["project.version"] = val
			case cur != nil && parent == "dependency":
				switch name {
				case "groupId":
					cur.group = val
				case "artifactId":
					cur.artifact = val
				case "version":
					cur.version = val
				}
			case name == "dependency" && cur != nil:
				deps = append(deps, *cur)
				cur = nil
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			text.Reset()
		}
	}
	for _, d := range deps {
		v := resolveProps(d.version, props)
		f.add("maven", resolveProps(d.group, props)+":"+resolveProps(d.artifact, props), v, isPlainVersion(v), false, d.line)
	}
}

var propRef = regexp.MustCompile(`\$\{([^}]+)\}`)

// resolveProps fills ${name}; a version that still names an unknown property counts as not given
func resolveProps(v string, props map[string]string) string {
	for i := 0; i < 5 && strings.Contains(v, "${"); i++ {
		v = propRef.ReplaceAllStringFunc(v, func(m string) string {
			if r, ok := props[m[2:len(m)-1]]; ok {
				return r
			}
			return m
		})
	}
	if strings.Contains(v, "${") {
		return ""
	}
	return v
}

var (
	gradleCoord  = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^"'\s:@]+)`)
	gradleMap    = regexp.MustCompile(`group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["']\s*,\s*version\s*[:=]\s*["']([^"']+)["']`)
	gradleVarDef = regexp.MustCompile(`(?:^|[\s(])(?:val\s+|var\s+|def\s+|set\(\s*["'])?([A-Za-z_][A-Za-z0-9_.]*)["']?\s*[=,]\s*["']([^"'$]+)["']`)
	gradleVarUse = regexp.MustCompile(`^\$\{?([A-Za-z_][A-Za-z0-9_.]*)\}?$`)
)

func parseGradle(f *file, content []byte) {
	vars := map[string]string{}
	//gradle.properties next to the build file
	if props, err := os.ReadFile(path.Join(path.Dir(f.absPath()), "gradle.properties")); err == nil {
		for _, l := range splitLines(props) {
			if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				vars[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	for _, l := range f.lines {
		for _, m := range gradleVarDef.FindAllStringSubmatch(l, -1) {
			vars[strings.TrimPrefix(m[1], "ext.")] = m[2]
		}
	}
	for i, l := range f.lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") {
			continue
		}
		var hits [][]string
		for _, m := range gradleCoord.FindAllStringSubmatch(l, -1) {
			hits = append(hits, m[1:])
		}
		for _, m := range gradleMap.FindAllStringSubmatch(l, -1) {
			hits = append(hits, m[1:])
		}
		for _, h := range hits {
			v := h[2]
			if m := gradleVarUse.FindStringSubmatch(v); m != nil {
				v = vars[strings.TrimPrefix(m[1], "ext.")]
			}
			if strings.Contains(v, "$") || strings.HasPrefix(v, "latest") {
				v = ""
			}
			f.add("maven", h[0]+":"+h[1], v, isPlainVersion(v), false, i+1)
		}
	}
}

// parseVersionCatalog reads gradle/libs.versions.toml
func parseVersionCatalog(f *file, content []byte) {
	entries := parseTOML(content)
	versions := map[string]string{}
	for _, e := range entries {
		if e.table != "versions" {
			continue
		}
		if v, ok := e.str(); ok {
			versions[e.key] = v
		} else if v, ok := e.inlineField("strictly"); ok {
			versions[e.key] = v
		} else if v, ok := e.inlineField("require"); ok {
			versions[e.key] = v
		}
	}
	for _, e := range entries {
		if e.table != "libraries" && e.table != "plugins" {
			continue
		}
		var module, version string
		if s, ok := e.str(); ok {
			parts := strings.Split(s, ":")
			if len(parts) < 2 {
				continue
			}
			module = parts[0] + ":" + parts[1]
			if len(parts) > 2 {
				version = parts[2]
			}
		} else {
			if m, ok := e.inlineField("module"); ok {
				module = m
			} else {
				g, _ := e.inlineField("group")
				n, _ := e.inlineField("name")
				module = g + ":" + n
			}
			if ref, ok := e.inlineField("version.ref"); ok {
				version = versions[ref]
			} else if v, ok := e.inlineField("version"); ok {
				version = v
			}
		}
		f.add("maven", module, version, isPlainVersion(version), false, e.line)
	}
}
