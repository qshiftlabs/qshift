package source

import (
	"path"
	"regexp"
	"strings"

	"github.com/qshiftlabs/qshift/internal/model"
)

var (
	// #[cfg(test)] and #[cfg(all(test, ...))] on the next item
	rustCfgTest = regexp.MustCompile(`^\s*#\[cfg\((?:all\(\s*)?test\b`)
	//any(test, feature = "testutils") is test code too, any(test, feature = "legacy") ships with the feature
	rustCfgAny   = regexp.MustCompile(`^\s*#\[cfg\(\s*any\(\s*test\b([^\]]*)`)
	rustFeature  = regexp.MustCompile(`feature\s*=\s*"([^"]*)"`)
	rustTestName = regexp.MustCompile(`(?i)(?:^|[-_])(?:unit_?|prop)?(?:test|mock|bench|fuzz|arbitrary)`)
	//flags only test tools set
	rustTestFlag = regexp.MustCompile(`^(?:fuzzing|doctest|doc|kani|miri|loom|bench|test|any|all)$`)
	rustWord     = regexp.MustCompile(`[A-Za-z_]\w*`)
	rustAll      = regexp.MustCompile(`all\([^()]*\)`)
	//items with a body; a comma in them (generics, where) is not their end
	rustItem = regexp.MustCompile(`^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:async|unsafe|const|default|extern(?:\s+"[^"]*")?)\s+)*(?:fn|impl|struct|enum|trait|mod|union|use|static|type|const|macro_rules)\b`)
)

// isRustCfgTest reports an attribute that leaves the next item out of normal builds
func isRustCfgTest(line string) bool {
	if rustCfgTest.MatchString(line) {
		return true
	}
	m := rustCfgAny.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	//all(ldk_test_vectors, feature = "x") needs its test flag
	list := rustAll.ReplaceAllStringFunc(m[1], func(all string) string {
		for _, w := range rustWord.FindAllString(all, -1) {
			if rustTestName.MatchString(w) {
				return ""
			}
		}
		return all
	})
	for _, f := range rustFeature.FindAllStringSubmatch(list, -1) {
		if !rustTestName.MatchString(f[1]) {
			return false
		}
	}
	for _, w := range rustWord.FindAllString(rustFeature.ReplaceAllString(list, ""), -1) {
		if !rustTestFlag.MatchString(w) && !rustTestName.MatchString(w) {
			return false
		}
	}
	return true
}

// rustTestLines marks the lines of Rust items under #[cfg(test)]: inline test modules and helpers. The
// item runs from the attribute to the brace that closes its first block, or to its first ; when it has none.
func rustTestLines(lines []string) []bool {
	var in []bool
	for i := 0; i < len(lines); i++ {
		if !isRustCfgTest(lines[i]) {
			continue
		}
		if in == nil {
			in = make([]bool, len(lines))
		}
		end := rustItemEnd(lines, i+1)
		for j := i; j <= end && j < len(lines); j++ {
			in[j] = true
		}
		i = end
	}
	return in
}

// rustItemEnd returns the last line of the item that starts at or after line from: braces are counted
// outside strings, character literals and comments.
func rustItemEnd(lines []string, from int) int {
	depth, paren, opened := 0, 0, false
	block := false
	field := true
	for i := from; i < len(lines); i++ {
		l := lines[i]
		field = field && !rustItem.MatchString(l)
		for k := 0; k < len(l); k++ {
			c := l[k]
			if block {
				if c == '*' && k+1 < len(l) && l[k+1] == '/' {
					block = false
					k++
				}
				continue
			}
			switch {
			case c == '/' && k+1 < len(l) && l[k+1] == '/':
				k = len(l)
			case c == '/' && k+1 < len(l) && l[k+1] == '*':
				block = true
				k++
			case c == '"':
				k = skipRustString(l, k)
			case c == '\'' && k+2 < len(l) && (l[k+2] == '\'' || l[k+1] == '\\'):
				//a character literal: '{', '\n', '\''
				if j := strings.IndexByte(l[k+2:], '\''); j >= 0 {
					k += 2 + j
				}
			case c == '{':
				depth++
				opened = true
			case c == '}':
				depth--
				if opened && depth == 0 {
					return i
				}
				//the end of the struct or enum around a field
				if depth < 0 {
					return max(i-1, from)
				}
			case c == '(' || c == '[':
				paren++
			case c == ')' || c == ']':
				paren--
			case c == ',' && field && !opened && depth == 0 && paren <= 0 && !inGenerics(l[:k]):
				//a field or an enum variant
				return i
			case c == ';' && !opened && depth == 0:
				return i
			}
		}
	}
	return len(lines) - 1
}

// inGenerics reports whether the text ends inside <...>: HashMap<K, V>
func inGenerics(s string) bool {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "->", ""), "=>", "")
	return strings.Count(s, "<") > strings.Count(s, ">")
}

// skipRustString returns the index of the quote that closes the string starting at k
func skipRustString(l string, k int) int {
	for j := k + 1; j < len(l); j++ {
		if l[j] == '\\' {
			j++
			continue
		}
		if l[j] == '"' {
			return j
		}
	}
	return len(l)
}

// rustInlineTests handles findings in #[cfg(test)] items of a Rust file the way test files are handled:
// dropped, or with tests kept and marked with TestReason; noIgnores keeps them as they are.
func rustInlineTests(fs []model.Finding, content []byte, tests, noIgnores bool) []model.Finding {
	if noIgnores || len(fs) == 0 || !strings.Contains(string(content), "cfg(") {
		return fs
	}
	in := rustTestLines(SplitLines(content))
	if in == nil {
		return fs
	}
	return asTestCode(fs, tests, func(f model.Finding) bool {
		l := f.Location.Line
		return l > 0 && l <= len(in) && in[l-1]
	})
}

// asTestCode drops the findings isTest picks, or with tests keeps them marked with TestReason
func asTestCode(fs []model.Finding, tests bool, isTest func(model.Finding) bool) []model.Finding {
	out := fs[:0]
	for _, f := range fs {
		if isTest(f) {
			if !tests {
				continue
			}
			if !f.Suppressed {
				f.Suppressed, f.SuppressReason = true, TestReason
			}
		}
		out = append(out, f)
	}
	return out
}

var (
	rustModDecl  = regexp.MustCompile(`^\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_]\w*)\s*;`)
	rustAttrOnly = regexp.MustCompile(`^\s*(#\[[^\]]*\]\s*)*(//.*)?$`)
)

// rustTestModules returns where the modules live that a Rust file declares under #[cfg(test)] without a
// body (#[cfg(test)] mod tests;): for each the module's file and its folder of submodules, slash paths
// ending in .rs and / relative to the scan root. Modules with a #[path] attribute are left out.
func rustTestModules(rel string, content []byte) []string {
	if !strings.Contains(string(content), "cfg(") {
		return nil
	}
	lines := SplitLines(content)
	dir, base := path.Dir(rel), path.Base(rel)
	if base != "mod.rs" && base != "lib.rs" && base != "main.rs" {
		dir = path.Join(dir, strings.TrimSuffix(base, ".rs"))
	}
	var out []string
	for i := 0; i < len(lines); i++ {
		if !isRustCfgTest(lines[i]) {
			continue
		}
		//the item follows on the same line or after more attributes
		text := lines[i][strings.IndexByte(lines[i], ']')+1:]
		for j := i + 1; rustAttrOnly.MatchString(text) && j < len(lines) && j <= i+4; j++ {
			text = lines[j]
		}
		if strings.Contains(text, "#[path") {
			continue
		}
		if m := rustModDecl.FindStringSubmatch(text); m != nil {
			out = append(out, path.Join(dir, m[1]+".rs"), path.Join(dir, m[1])+"/")
		}
	}
	return out
}

// inRustTestModule reports whether a slash path is one of the module files or below one of the folders
// from rustTestModules
func inRustTestModule(rel string, mods []string) bool {
	for _, m := range mods {
		if rel == m || strings.HasSuffix(m, "/") && strings.HasPrefix(rel, m) {
			return true
		}
	}
	return false
}
