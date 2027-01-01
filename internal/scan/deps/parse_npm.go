package deps

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// keyOffset finds the JSON key "key" (followed by a colon) at or after from; -1 when missing.
// The keys of the file are indexed on the first call, so lock files with many packages stay linear.
func (f *file) keyOffset(content []byte, key string, from int) int {
	if from < 0 {
		from = 0
	}
	if f.keys == nil {
		f.keys = jsonKeys(content)
	}
	q, _ := json.Marshal(key)
	offs := f.keys[string(q[1:len(q)-1])]
	i := sort.SearchInts(offs, from)
	if i == len(offs) {
		return -1
	}
	return offs[i]
}

// jsonKeys maps every string followed by a colon, as written between its quotes, to its offsets
func jsonKeys(content []byte) map[string][]int {
	keys := map[string][]int{}
	for i := 0; i < len(content); i++ {
		if content[i] != '"' {
			continue
		}
		start := i
		j := i + 1
		for j < len(content) && content[j] != '"' {
			if content[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(content) {
			break
		}
		k := j + 1
		for k < len(content) && (content[k] == ' ' || content[k] == '\t' || content[k] == '\r' || content[k] == '\n') {
			k++
		}
		if k < len(content) && content[k] == ':' {
			name := string(content[start+1 : j])
			keys[name] = append(keys[name], start)
		}
		i = j
	}
	return keys
}

// lineAt turns a byte offset into a 1-based line, 0 for -1
func (f *file) lineAt(content []byte, off int) int {
	if off < 0 || off > len(content) {
		return 0
	}
	if f.newlines == nil {
		f.newlines = []int{}
		for i, b := range content {
			if b == '\n' {
				f.newlines = append(f.newlines, i)
			}
		}
	}
	return sort.SearchInts(f.newlines, off) + 1
}

var npmSections = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions"}

func parsePackageJSON(f *file, content []byte) {
	var pkg map[string]json.RawMessage
	if !f.readJSON(content, &pkg) {
		return
	}
	for _, sec := range npmSections {
		var deps map[string]any
		if json.Unmarshal(pkg[sec], &deps) != nil {
			continue
		}
		from := f.keyOffset(content, sec, 0)
		for name, raw := range deps {
			spec, ok := raw.(string)
			if !ok {
				continue
			}
			spec = strings.TrimSpace(spec)
			key := name
			if real, ok := strings.CutPrefix(spec, "npm:"); ok {
				if at := strings.LastIndex(real, "@"); at > 0 {
					name, spec = real[:at], real[at+1:]
				}
			}
			//files, links, git and workspace references have no registry version
			if strings.Contains(spec, ":") || strings.Contains(spec, "/") {
				continue
			}
			if spec == "*" || spec == "latest" || spec == "" {
				spec = ""
			}
			exact := isPlainVersion(strings.TrimPrefix(spec, "="))
			f.add("npm", name, strings.TrimPrefix(spec, "="), exact, false, f.lineAt(content, f.keyOffset(content, key, from)))
		}
	}
}

func parsePackageLock(f *file, content []byte) {
	var lock struct {
		Packages     map[string]npmEntry        `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if !f.readJSON(content, &lock) {
		return
	}
	if len(lock.Packages) > 0 {
		direct := npmDirect(lock.Packages)
		keys := make([]string, 0, len(lock.Packages))
		for key := range lock.Packages {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			p := lock.Packages[key]
			if !strings.Contains(key, "node_modules/") || strings.HasSuffix(key, "/") || p.Link || p.Version == "" {
				continue
			}
			f.add("npm", npmFolderName(key), p.Version, true, true, f.lineAt(content, f.keyOffset(content, key, 0)))
			f.deps[len(f.deps)-1].via = direct[key]
		}
		return
	}
	//lockfileVersion 1: nested "dependencies"
	var walk func(deps map[string]json.RawMessage)
	walk = func(deps map[string]json.RawMessage) {
		for name, raw := range deps {
			var d struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(raw, &d) != nil {
				continue
			}
			if isPlainVersion(d.Version) {
				f.add("npm", name, d.Version, true, true, f.lineAt(content, f.keyOffset(content, name, 0)))
			}
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
}

var yarnVersion = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?`)

// parseYarnLock reads both yarn v1 and berry: a header of "name@range" entries, then an indented version line
func parseYarnLock(f *file, _ []byte) {
	var names []string
	headLine := 0
	for i, line := range f.lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' && strings.HasSuffix(strings.TrimSpace(line), ":") {
			names = names[:0]
			headLine = i + 1
			for _, part := range strings.Split(strings.TrimSuffix(strings.TrimSpace(line), ":"), ",") {
				part = strings.Trim(strings.TrimSpace(part), `"`)
				if n := npmName(part); n != "" {
					names = append(names, n)
				}
			}
			continue
		}
		if m := yarnVersion.FindStringSubmatch(line); m != nil && len(names) > 0 {
			seen := map[string]bool{}
			for _, n := range names {
				if !seen[n] {
					seen[n] = true
					f.add("npm", n, m[1], true, true, headLine)
				}
			}
			names = names[:0]
		}
	}
}

// npmName takes the package name from "name@range" or "@scope/name@npm:range"
func npmName(spec string) string {
	//an alias: old-elliptic@npm:elliptic@^6
	if _, real, ok := strings.Cut(spec, "@npm:"); ok && strings.LastIndex(real, "@") > 0 {
		spec = real
	}
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return ""
	}
	return spec[:at]
}

func parsePnpmLock(f *file, content []byte) {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil || len(doc.Content) == 0 {
		if err != nil {
			f.broken = fmt.Errorf("not valid YAML: %w", err)
		}
		return
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "packages" {
			continue
		}
		pkgs := root.Content[i+1]
		for j := 0; j+1 < len(pkgs.Content); j += 2 {
			k := pkgs.Content[j]
			name, version := pnpmKey(k.Value)
			if name != "" {
				f.add("npm", name, version, true, true, k.Line)
			}
		}
	}
}

// pnpmKey splits "/name@1.2.3(peer)", "name@1.2.3" (v9) and "/name/1.2.3" (v5)
func pnpmKey(key string) (string, string) {
	key = strings.TrimPrefix(key, "/")
	if i := strings.Index(key, "("); i >= 0 {
		key = key[:i]
	}
	if at := strings.LastIndex(key, "@"); at > 0 {
		return key[:at], key[at+1:]
	}
	if slash := strings.LastIndex(key, "/"); slash > 0 {
		return key[:slash], key[slash+1:]
	}
	return "", ""
}
