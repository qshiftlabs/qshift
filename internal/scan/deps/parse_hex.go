package deps

import (
	"regexp"
	"strings"
)

// Hex packages (Erlang and Elixir): mix.lock and rebar.lock pin versions, mix.exs and rebar.config name them
var (
	//"jose": {:hex, :jose, "1.11.10", ...
	mixLockDep = regexp.MustCompile(`^\s*"([a-z][a-z0-9_]*)":\s*\{:hex,\s*:[a-z0-9_]+,\s*"([^"]+)"`)
	//{<<"jose">>,{pkg,<<"jose">>,<<"1.11.10">>},0}
	rebarLockDep = regexp.MustCompile(`\{<<"([a-z][a-z0-9_]*)">>,\s*\{pkg,\s*<<"[a-z0-9_]+">>,\s*<<"([^"]+)">>`)
	//{:jose, "~> 1.11"}, {:jose, github: "...", tag: "1.11.12"}
	mixExsDep = regexp.MustCompile(`\{\s*:([a-z][a-z0-9_]*)\s*,\s*(?:"([^"]*)"|[a-z_]+:)`)
	//{jose, "1.11.10"}, {jose, {git, "...", {tag, "1.11.12"}}}, {jose, {pkg, jose}}
	rebarConfigDep = regexp.MustCompile(`\{\s*([a-z][a-z0-9_]*)\s*,\s*(?:"([^"]*)"|\{\s*(?:git|pkg|hg)\b)`)
)

func parseMixLock(f *file, _ []byte) {
	for i, raw := range f.lines {
		if m := mixLockDep.FindStringSubmatch(raw); m != nil {
			f.add("hex", m[1], m[2], true, true, i+1)
		}
	}
}

func parseRebarLock(f *file, _ []byte) {
	for i, raw := range f.lines {
		for _, m := range rebarLockDep.FindAllStringSubmatch(raw, -1) {
			f.add("hex", m[1], m[2], true, true, i+1)
		}
	}
}

func parseMixExs(f *file, _ []byte) {
	for i, raw := range f.lines {
		if strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		for _, m := range mixExsDep.FindAllStringSubmatch(raw, -1) {
			f.add("hex", m[1], m[2], isPlainVersion(m[2]), false, i+1)
		}
	}
}

func parseRebarConfig(f *file, _ []byte) {
	for i, raw := range f.lines {
		if strings.HasPrefix(strings.TrimSpace(raw), "%") {
			continue
		}
		for _, m := range rebarConfigDep.FindAllStringSubmatch(raw, -1) {
			f.add("hex", m[1], m[2], isPlainVersion(m[2]), false, i+1)
		}
	}
}
