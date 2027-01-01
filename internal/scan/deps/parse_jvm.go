package deps

import (
	"encoding/xml"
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
	dec := newXML(content)
	for {
		tok, err := dec.Token()
		if err != nil {
			f.endXML(err)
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
	//a module takes the properties of its parents; its own win
	if strings.Contains(string(content), "${") {
		for _, parent := range f.above("pom.xml") {
			for k, v := range xmlProperties(parent) {
				if _, ok := props[k]; !ok {
					props[k] = v
				}
			}
		}
	}
	for _, d := range deps {
		v := resolveProps(d.version, props)
		f.addRef("maven", resolveProps(d.group, props)+":"+resolveProps(d.artifact, props), v, strings.TrimSpace(d.version), d.line)
	}
}

// xmlProperties are the values an XML build file sets by element: <bc.version>1.70</bc.version>
func xmlProperties(content []byte) map[string]string {
	out := map[string]string{}
	for _, m := range xmlProperty.FindAllStringSubmatch(xmlComment.ReplaceAllString(string(content), ""), -1) {
		if _, ok := out[m[1]]; m[1] == m[3] && !ok {
			out[m[1]] = m[2]
		}
	}
	return out
}

var xmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)

var xmlProperty = regexp.MustCompile(`<([\w.-]+)(?:\s[^<>]*)?>\s*([^<>\s]+)\s*</([\w.-]+)>`)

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
)

var (
	//'org.bouncycastle:bcprov-jdk18on:' + bcVersion
	gradlePlus = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):["']\s*\+\s*([A-Za-z_][\w.]*)`)
	//ext.versions = [bouncycastle: '1.70', junit: '5']
	gradleEntry   = regexp.MustCompile(`[\[,(\s]["']?([A-Za-z_][\w-]*)["']?\s*:\s*["'](\d[^"'$\s]*)["']`)
	propertyValue = regexp.MustCompile(`^\d[\w.+-]*$`)
	gradleRef     = regexp.MustCompile(`^(?:\$\{?)?(?:rootProject\.|project\.|ext\.|extra\.)*([A-Za-z_][\w.-]*)\}?$`)
)

// gradleVars collects the versions a build script or gradle.properties sets; what is known already stays
func gradleVars(vars map[string]string, lines []string) {
	set := func(k, v string) {
		if _, ok := vars[k]; !ok {
			vars[k] = v
		}
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") {
			continue
		}
		for _, m := range gradleVarDef.FindAllStringSubmatch(l, -1) {
			set(strings.TrimPrefix(m[1], "ext."), m[2])
		}
		for _, m := range gradleEntry.FindAllStringSubmatch(" "+l, -1) {
			set("."+m[1], m[2])
		}
		//gradle.properties: bcVersion=1.70
		if k, v, ok := strings.Cut(t, "="); ok && propertyValue.MatchString(strings.TrimSpace(v)) && !strings.ContainsAny(strings.TrimSpace(k), " \t\"'(") {
			set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
}

func parseGradle(f *file, _ []byte) {
	vars := map[string]string{}
	gradleVars(vars, f.lines)
	for _, b := range f.above("gradle.properties", "build.gradle", "build.gradle.kts", "gradle/dependencies.gradle", "gradle/versions.gradle", "dependencies.gradle", "versions.gradle") {
		gradleVars(vars, splitLines(b))
	}
	for i, l := range f.lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") {
			continue
		}
		var hits [][]string
		for _, re := range []*regexp.Regexp{gradleCoord, gradleMap} {
			for _, m := range re.FindAllStringSubmatch(l, -1) {
				hits = append(hits, m[1:])
			}
		}
		for _, m := range gradlePlus.FindAllStringSubmatch(l, -1) {
			hits = append(hits, []string{m[1], m[2], "$" + m[3]})
		}
		for _, h := range hits {
			v, ref := h[2], ""
			if strings.Contains(v, "$") {
				ref, v = v, ""
				if m := gradleRef.FindStringSubmatch(ref); m != nil {
					v = vars[m[1]]
					if k := strings.LastIndex(m[1], "."); v == "" && k >= 0 {
						v = vars[m[1][k:]]
					}
				}
			}
			if strings.HasPrefix(v, "latest") {
				v = ""
			}
			f.addRef("maven", h[0]+":"+h[1], v, ref, i+1)
		}
	}
}

// gradleLocked is org.bouncycastle:bcprov-jdk18on:1.70=compileClasspath,runtimeClasspath
var gradleLocked = regexp.MustCompile(`^([\w.-]+):([\w.-]+):([^=\s]+)=`)

func parseGradleLock(f *file, _ []byte) {
	for i, l := range f.lines {
		if m := gradleLocked.FindStringSubmatch(l); m != nil {
			f.add("maven", m[1]+":"+m[2], m[3], true, true, i+1)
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
	type lib struct {
		module, group, name, version, ref string
		line                              int
	}
	libs := map[string]*lib{}
	var order []string
	get := func(k string, line int) *lib {
		if libs[k] == nil {
			libs[k] = &lib{line: line}
			order = append(order, k)
		}
		return libs[k]
	}
	set := func(l *lib, field, v string) {
		switch field {
		case "module":
			l.module = v
		case "group":
			l.group = v
		case "name":
			l.name = v
		case "version", "version.strictly", "version.require", "version.prefer":
			l.version = v
		case "version.ref":
			l.ref = v
		}
	}
	for _, e := range entries {
		table, sub, _ := strings.Cut(e.table, ".")
		if table != "libraries" && table != "plugins" {
			continue
		}
		v, isStr := e.str()
		switch {
		//[libraries.bc] with a field per line
		case sub != "" && isStr:
			set(get(e.table, e.tableLine), e.key, v)
		case sub != "":
			for _, f := range []string{"strictly", "require", "ref"} {
				if x, ok := e.inlineField(f); ok && e.key == "version" {
					set(get(e.table, e.tableLine), "version."+f, x)
				}
			}
		//bc.module = "..."
		case isStr && strings.Contains(e.key, "."):
			k, field, _ := strings.Cut(e.key, ".")
			set(get(e.table+"."+k, e.line), field, v)
		case isStr:
			parts := strings.Split(v, ":")
			if len(parts) < 2 {
				continue
			}
			l := get(e.table+"."+e.key, e.line)
			l.module = parts[0] + ":" + parts[1]
			if len(parts) > 2 {
				l.version = parts[2]
			}
		default:
			l := get(e.table+"."+e.key, e.line)
			for _, f := range []string{"module", "group", "name", "version", "version.ref"} {
				if x, ok := e.inlineField(f); ok {
					set(l, f, x)
				}
			}
			//version = { strictly = "1.70" }
			for _, f := range []string{"ref", "strictly", "require"} {
				if x, ok := e.inlineField(f); ok && l.version == "" && l.ref == "" {
					set(l, "version."+f, x)
				}
			}
		}
	}
	for _, k := range order {
		l := libs[k]
		if l.module == "" {
			l.module = l.group + ":" + l.name
		}
		if l.ref != "" {
			l.version = versions[l.ref]
		}
		f.addRef("maven", l.module, l.version, l.ref, l.line)
	}
}
