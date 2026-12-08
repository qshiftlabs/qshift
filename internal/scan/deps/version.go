package deps

import (
	"regexp"
	"strconv"
	"strings"
)

var numPart = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)

// versionParts returns the leading numeric parts of a version: "v1.78.1-beta" gives [1 78 1], nil when there are none.
func versionParts(v string) []int {
	m := numPart.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return nil
	}
	var out []int
	for _, s := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// compareVersions orders two versions by their numeric parts; missing parts count as 0.
func compareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := 0, 0
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// comparator is an optional operator and a version, e.g. ">=42", "^1.2", "~=46.0", "1.3.*".
var comparator = regexp.MustCompile(`(===|==|>=|<=|~=|!=|>|<|\^|~|=)?\s*v?(\d+(?:\.(?:\d+|[xX*+]))*)`)

// lowerBound returns the lowest version a version range allows.
// ok is false when the range names no version at all (unpinned, "*", "latest").
func lowerBound(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", false
	}
	//Maven and NuGet ranges: [1.78,1.80) or (,1.80]
	if s[0] == '[' || s[0] == '(' {
		inner := strings.TrimLeft(s, "[( ")
		low := strings.TrimSpace(strings.SplitN(inner, ",", 2)[0])
		if versionParts(low) == nil {
			return "0", true
		}
		return low, true
	}
	low, seenUpper := "", false
	for _, m := range comparator.FindAllStringSubmatch(s, -1) {
		switch m[1] {
		case "<", "<=", "!=":
			seenUpper = true
			continue
		}
		v := trimWildcard(m[2])
		if v == "" {
			return "0", true
		}
		if low == "" || compareVersions(v, low) < 0 {
			low = v
		}
	}
	if low == "" {
		if seenUpper {
			return "0", true
		}
		return "", false
	}
	return low, true
}

// trimWildcard cuts "1.3.*" or "1.x" to the fixed part, "" when nothing is fixed
func trimWildcard(v string) string {
	parts := strings.Split(v, ".")
	var keep []string
	for _, p := range parts {
		if p == "*" || p == "x" || p == "X" || p == "+" {
			break
		}
		keep = append(keep, p)
	}
	return strings.Join(keep, ".")
}

var plainVersion = regexp.MustCompile(`^v?\d+(\.\d+)*([-+.][0-9A-Za-z.-]+)?$`)

// isPlainVersion reports whether s is one exact version, not a range.
func isPlainVersion(s string) bool {
	return plainVersion.MatchString(strings.TrimSpace(s))
}
