// Package source scans source files with import-gated regex rules.
package source

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/qshiftlabs/qshift/internal/model"
	"github.com/qshiftlabs/qshift/internal/rules"
	"github.com/qshiftlabs/qshift/internal/scan/keyfiles"
	"github.com/qshiftlabs/qshift/internal/until"
	"github.com/qshiftlabs/qshift/internal/walk"
)

// Languages by file extension.
var extLang = map[string]string{
	".py":     "python",
	".pyw":    "python",
	".cs":     "csharp",
	".razor":  "csharp",
	".cshtml": "csharp",
	".js":     "javascript",
	".mjs":    "javascript",
	".cjs":    "javascript",
	".jsx":    "javascript",
	".ts":     "javascript",
	".mts":    "javascript",
	".cts":    "javascript",
	".tsx":    "javascript",
	//single-file components: the script block is JavaScript or TypeScript
	".vue":    "javascript",
	".svelte": "javascript",
	".astro":  "javascript",
	".java":   "java",
	".kt":     "java",
	".kts":    "java",
	//other JVM languages call the same JCA and BouncyCastle classes
	".scala":  "java",
	".groovy": "java",
	".go":     "go",
	".rs":     "rust",
	".php":    "php",
	".phtml":  "php",
	".php5":   "php",
	".php7":   "php",
	".php8":   "php",
	".rb":     "ruby",
	".rake":   "ruby",
	".swift":  "swift",
	//C and C++ share one rule set: headers are ambiguous and the libraries are C APIs
	".c":   "c",
	".h":   "c",
	".cc":  "c",
	".cpp": "c",
	".cxx": "c",
	".c++": "c",
	".hh":  "c",
	".hpp": "c",
	".hxx": "c",
	".h++": "c",
	".ipp": "c",
	".inl": "c",
	".ino": "c",
	//Objective-C++ (OpenSSL, CommonCrypto); .m is left out, MATLAB uses it too
	".mm": "c",
	//shell scripts and makefiles: key generation commands (openssl, ssh-keygen, gpg)
	".sh":   "shell",
	".bash": "shell",
	".zsh":  "shell",
	".bat":  "shell",
	".cmd":  "shell",
	".ksh":  "shell",
	".mk":   "shell",
	//PowerShell runs the same openssl and ssh-keygen commands, plus its own cmdlets (rules/shell/powershell.yaml)
	".ps1":  "shell",
	".psm1": "shell",
	".tf":   "terraform",
	".sol":  "solidity",
	//Erlang and Elixir call the same OTP modules (crypto, public_key, ssl), so they share one rule set
	".erl":  "erlang",
	".hrl":  "erlang",
	".ex":   "erlang",
	".exs":  "erlang",
	".dart": "dart",
	".lua":  "lua",
	".zig":  "zig",
}

// otherLang names code files of languages without rules, so a scan can say what it could not read.
// Only extensions that are clearly program code; .m (Objective-C or MATLAB) and .v (Verilog or V) are left out.
var otherLang = map[string]string{
	".pl":    "Perl",
	".pm":    "Perl",
	".hs":    "Haskell",
	".ml":    "OCaml",
	".mli":   "OCaml",
	".clj":   "Clojure",
	".cljs":  "Clojure",
	".cljc":  "Clojure",
	".nim":   "Nim",
	".jl":    "Julia",
	".fs":    "F#",
	".fsx":   "F#",
	".vb":    "Visual Basic",
	".vy":    "Vyper",
	".move":  "Move",
	".cairo": "Cairo",
	".cr":    "Crystal",
	".pas":   "Pascal",
	".r":     "R",
}

// OtherLanguage is the name of the language of a code file that has no rules, or "".
func OtherLanguage(rel string) string {
	return otherLang[strings.ToLower(path.Ext(rel))]
}

// ConfLanguage is the rule language of server and library config files (nginx, Apache, HAProxy, Caddy,
// OpenSSH, OpenSSL, Postfix, Dovecot). They are told apart by their directives, not by the file name.
const ConfLanguage = "conf"

// K8sLanguage is the rule language of Kubernetes manifests (.yaml and .yml with apiVersion and kind).
const K8sLanguage = "k8s"

// ShellLanguage is the rule language of shell scripts, Dockerfiles, Makefiles and CI workflow files,
// where keys and certificates are made with openssl, ssh-keygen and gpg.
const ShellLanguage = "shell"

// isShellFile reports a Dockerfile, Makefile or CI workflow by its lower-case name and slash path.
func isShellFile(rel, name string) bool {
	switch {
	case isJenkinsfile(name):
		return true
	case name == "dockerfile" || name == "containerfile" || strings.HasPrefix(name, "dockerfile.") || strings.HasSuffix(name, ".dockerfile"),
		strings.HasPrefix(name, "containerfile."), strings.HasPrefix(name, "dockerfile-") && path.Ext(name) == "", strings.HasPrefix(name, "dockerfile_") && path.Ext(name) == "":
		return true
	case name == "makefile" || name == "gnumakefile" || name == "justfile" || name == "makefile.am" || name == "makefile.in":
		return true
	case name == ".gitlab-ci.yml" || name == ".gitlab-ci.yaml" || name == "azure-pipelines.yml" || name == "azure-pipelines.yaml" || name == "bitbucket-pipelines.yml" || name == ".travis.yml":
		return true
	}
	ext := path.Ext(name)
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	dir := "/" + strings.ToLower(rel)
	return strings.Contains(dir, "/.github/workflows/") || strings.Contains(dir, "/.circleci/") || name == "action.yml" || name == "action.yaml"
}

// Config files by exact name, by extension, and every file in these folders.
var (
	confNames = map[string]bool{"sshd_config": true, "ssh_config": true, "caddyfile": true, "main.cf": true, "master.cf": true,
		"java.security": true, "web.config": true, "app.config": true, "machine.config": true}
	confExts = map[string]bool{".conf": true, ".cnf": true, ".cfg": true, ".vhost": true, ".properties": true, ".ovpn": true,
		//MikroTik exports and scripts, F5 single configuration files: read only when hasTLSSettings knows them
		".rsc": true, ".scf": true}
	confDirs = map[string]bool{"sites-available": true, "sites-enabled": true, "conf.d": true, "conf-available": true, "conf-enabled": true,
		"sshd_config.d": true, "ssh_config.d": true, "snippets": true}
	//templates of config files (Ansible, Chef, Helm): nginx.conf.j2
	templateExts = []string{".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".template", ".erb"}
	//docs and data that sit in config folders (snippets/README.md) but are not config
	notConfExts = map[string]bool{".md": true, ".markdown": true, ".rst": true, ".txt": true, ".json": true, ".yaml": true, ".yml": true,
		".xml": true, ".html": true, ".htm": true, ".csv": true, ".toml": true, ".sh": true, ".ps1": true, ".lua": true}
)

// Display names of the rule languages, for reports and the website.
var langNames = map[string]string{
	"python": "Python", "csharp": "C#", "javascript": "JavaScript", "java": "Java", "go": "Go", "c": "C/C++",
	"rust": "Rust", "php": "PHP", "ruby": "Ruby", "swift": "Swift", ConfLanguage: "Server config", K8sLanguage: "Kubernetes",
	ShellLanguage: "Shell", "terraform": "Terraform", "solidity": "Solidity", "erlang": "Erlang",
	"dart": "Dart", "lua": "Lua", "zig": "Zig",
}

// DisplayLanguage names the language of a scanned file: TypeScript and Kotlin apart from the rule
// languages they share (javascript, java).
func DisplayLanguage(rel, lang string) string {
	switch strings.ToLower(path.Ext(rel)) {
	case ".ts", ".tsx", ".mts", ".cts":
		return "TypeScript"
	case ".kt", ".kts":
		return "Kotlin"
	case ".properties":
		return "Java properties"
	case ".ps1", ".psm1":
		return "PowerShell"
	case ".bat", ".cmd":
		return "Windows batch"
	case ".ex", ".exs":
		return "Elixir"
	}
	if lang == ShellLanguage {
		name := strings.ToLower(path.Base(rel))
		switch {
		case isJenkinsfile(name):
			return "Jenkinsfile"
		case strings.Contains(name, "dockerfile") || name == "containerfile":
			return "Dockerfile"
		case name == "makefile" || name == "gnumakefile" || name == "justfile" || strings.HasSuffix(name, ".mk"):
			return "Makefile"
		case strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml"):
			return "CI workflow"
		}
	}
	return langNames[lang]
}

// LanguageOf returns the language of a file from its slash path relative to the scan root, "" when not supported.
func LanguageOf(rel string) string {
	name := strings.ToLower(path.Base(rel))
	if l := Language(name); l != "" {
		return l
	}
	if isShellFile(rel, name) {
		return ShellLanguage
	}
	for _, t := range templateExts {
		if strings.HasSuffix(name, t) {
			name = strings.TrimSuffix(name, t)
			break
		}
	}
	dir := strings.ToLower(path.Base(path.Dir(rel)))
	ext := path.Ext(name)
	if confNames[name] || confExts[ext] || (confDirs[dir] && !notConfExts[ext]) || dotnetConfig(name) || sshConfig(name, ext) {
		return ConfLanguage
	}
	if ext == ".yaml" || ext == ".yml" || ext == ".bicep" {
		return K8sLanguage
	}
	//Traefik settings and App Transport Security, read only when hasTLSSettings finds them
	if ext == ".toml" || strings.HasSuffix(name, "info.plist") {
		return ConfLanguage
	}
	return ""
}

var (
	//Traefik, Envoy and Istio TLS settings in a YAML file that is no Kubernetes manifest
	proxyYAML = regexp.MustCompile(`(?m)^\s*(-\s*)?["']?(curvePreferences|ecdh_curves|ecdhCurves|tls_(minimum|maximum)_protocol_version|(min|max)Version["']?:\s*["']?VersionTLS1)`)
	//AWS CloudFormation and SAM templates
	cfnTemplate = regexp.MustCompile(`(?m)(?:^\s*|[{,]\s*)["']?Type["']?\s*:\s*["']?AWS::\w`)
	//Google Cloud KMS and Certificate Authority Service keys, Azure Key Vault keys: request bodies and templates
	gcpKey   = regexp.MustCompile(`algorithm["']?\s*:\s*["']?(RSA_(SIGN|DECRYPT|PSS|PKCS1)_|EC_(SIGN_|P\d)|KEM_(XWING|ECDH)|ML_KEM_|PQ_SIGN_)`)
	azureKey = regexp.MustCompile(`(kty|keyType|defaultValue)["']?\s*:\s*["']?(RSA|EC)(-HSM)?\b|(kty:\s[^'"\n]*\?|string\s*=)\s*'(RSA|EC)(-HSM)?'`)
	awsKey   = regexp.MustCompile(`[kK]ey(Spec|PairSpec|Algorithm)["']?\s*:\s*["']?(RSA[_-]\d|ECC?[_-][a-zN]|ECC_SECG|SM2\b|ML_)`)
	//Traefik TLS options in TOML
	routerOS    = regexp.MustCompile(`(?m)^\s*(:\w+|/(ip|ipv6|interface|system|certificate|routing|tool|ppp|user|queue|file|import|log|snmp|radius)\b)`)
	traefikTOML = regexp.MustCompile(`(?m)^\s*(curvePreferences\s*=|(min|max)Version\s*=\s*"VersionTLS1)`)
)

// hasTLSSettings says whether a file whose name alone does not make it a config file has settings the rules read
func hasTLSSettings(rel, lang string, content []byte) bool {
	name := strings.ToLower(path.Base(rel))
	switch {
	case lang == K8sLanguage:
		return IsManifest(content) || springConfig.MatchString(path.Base(rel)) || proxyYAML.Match(content) || isCFN(content) || isCloudKey(content)
	case lang == ConfLanguage && strings.HasSuffix(name, ".toml"):
		return traefikTOML.Match(content)
	case lang == ConfLanguage && strings.HasSuffix(name, "info.plist"):
		return bytes.Contains(content, []byte("MinimumTLSVersion"))
	case lang == ConfLanguage && strings.HasSuffix(name, ".rsc"):
		return routerOS.Match(content)
	case lang == ConfLanguage && strings.HasSuffix(name, ".scf"):
		return bytes.Contains(content, []byte("ltm ")) || bytes.Contains(content, []byte("net ipsec"))
	}
	return true
}

// isCFN reports an AWS CloudFormation or SAM template; the plain text is looked for first, it is far cheaper than the pattern
func isCFN(content []byte) bool {
	return bytes.Contains(content, []byte("AWS::")) && cfnTemplate.Match(content)
}

// cloudKeyMarks are words of a file that asks Azure for a key; kty alone is also in every JSON Web Key
var cloudKeyMarks = [][]byte{[]byte("Microsoft.KeyVault/"), []byte("key_props"), []byte("keyProperties"), []byte("key_size"), []byte("key_ops")}

// isCloudKey reports a Google Cloud, Azure or AWS request body or template that makes a key
func isCloudKey(content []byte) bool {
	if bytes.Contains(content, []byte("algorithm")) && gcpKey.Match(content) {
		return true
	}
	if (bytes.Contains(content, []byte("eySpec")) || bytes.Contains(content, []byte("eyPairSpec")) || bytes.Contains(content, []byte("eyAlgorithm"))) && awsKey.Match(content) {
		return true
	}
	for _, m := range cloudKeyMarks {
		if bytes.Contains(content, m) {
			return azureKey.Match(content)
		}
	}
	return false
}

// panosMarks are elements of a PAN-OS configuration in XML
var panosMarks = [][]byte{[]byte("<ike-crypto-profiles>"), []byte("<ipsec-crypto-profiles>"), []byte("<ssl-tls-service-profile>"), []byte("<ssl-protocol-settings>")}

// maybeByContent is the rule language a file can have by its lower-case name when only its content tells whether the
// rules read it: CloudFormation templates and cloud key requests (.json, .template), PAN-OS configurations (.xml); "" for others
func maybeByContent(name string) string {
	switch {
	case name == "package-lock.json" || name == "npm-shrinkwrap.json" || name == "pom.xml":
		return ""
	case strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".template"):
		return K8sLanguage
	case strings.HasSuffix(name, ".xml"):
		return ConfLanguage
	}
	return ""
}

// knownContent reports whether the rules read a file that maybeByContent names
func knownContent(lang string, content []byte) bool {
	if lang != ConfLanguage {
		return isCFN(content) || isCloudKey(content)
	}
	return isPanosXML(content)
}

// dotnetConfig reports a .NET config file: Web.Release.config, MyApp.exe.config, MyLib.dll.config
func dotnetConfig(name string) bool {
	if !strings.HasSuffix(name, ".config") {
		return false
	}
	return strings.HasPrefix(name, "web.") || strings.HasPrefix(name, "app.") || strings.HasSuffix(name, ".exe.config") || strings.HasSuffix(name, ".dll.config")
}

// sshConfig reports a copy or variant of an OpenSSH config: sshd_config_bastion, sshd_config.hardened
func sshConfig(name, ext string) bool {
	return (strings.HasPrefix(name, "sshd_config") || strings.HasPrefix(name, "ssh_config")) && !notConfExts[ext]
}

// springConfig matches Spring Boot's own YAML files, which take the k8s rules too (ssl settings)
var springConfig = regexp.MustCompile(`^(application|bootstrap)(-[A-Za-z0-9_.-]+)?\.ya?ml$`)

// IsManifest reports whether YAML content is a Kubernetes manifest (apiVersion and kind at the start of a line).
func IsManifest(content []byte) bool {
	return manifestAPI.Match(content) && manifestKind.Match(content)
}

var (
	manifestAPI  = regexp.MustCompile(`(?m)^\s*-?\s*apiVersion:\s*\S`)
	manifestKind = regexp.MustCompile(`(?m)^\s*-?\s*kind:\s*\S`)
)

// shebangLang names the language of a script without an extension from its first line (#!/usr/bin/env python3)
var shebangLang = regexp.MustCompile(`^#![^\n]*?[/ ](python|node|ruby|php|sh|bash|zsh|ksh|dash)[0-9.]*(\s|$)`)

var shebangRules = map[string]string{"python": "python", "node": "javascript", "ruby": "ruby", "php": "php",
	"sh": ShellLanguage, "bash": ShellLanguage, "zsh": ShellLanguage, "ksh": ShellLanguage, "dash": ShellLanguage}

// scriptLanguage reads the first line of a file without an extension; "" when it is not a known script
func scriptLanguage(abs string) string {
	f, err := os.Open(abs)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 256)
	n, _ := io.ReadFull(f, head)
	m := shebangLang.FindSubmatch(head[:n])
	if m == nil {
		return ""
	}
	return shebangRules[string(m[1])]
}

// Line comment prefixes per language: whole comment lines (and Python doctest lines) are not matched.
// Languages with "/*" also have block comments, whose inner lines are tracked by commentLines.
var lineComment = map[string][]string{
	"python":      {"#", ">>>"},
	"csharp":      {"//", "/*"},
	"javascript":  {"//", "/*"},
	"java":        {"//", "/*"},
	"go":          {"//", "/*"},
	"c":           {"//", "/*"},
	"rust":        {"//", "/*"},
	"php":         {"//", "#", "/*"},
	"ruby":        {"#"},
	"swift":       {"//", "/*"},
	ConfLanguage:  {"#", ";"},
	K8sLanguage:   {"#"},
	ShellLanguage: {"#"},
	"terraform":   {"#", "//", "/*"},
	"solidity":    {"//", "/*"},
	"erlang":      {"%"},
	"dart":        {"//", "/*"},
	"lua":         {"--"},
	"zig":         {"//"},
	//Elixir files take the erlang rules but comment with #; % starts a map there (%{...}), iex> lines are doc examples
	elixirComments: {"#", "iex>", "...>"},
	bicepComments:  {"//", "/*", "#"},
	//commentLines knows the block form <!-- -->
	xmlComments:     {"<!--"},
	kotlinComments:  {"//", "/*"},
	jenkinsComments: {"//", "/*", "#"},
	batchComments:   {"::", "rem "},
}

// kotlinComments is the comment key of Kotlin and Scala files, which take the java rules: their comments nest
const kotlinComments = "kotlin"

// jenkinsComments is the comment key of a Jenkinsfile, Groovy with shell commands in strings
const jenkinsComments = "jenkins"

// batchComments is the comment key of Windows command files
const batchComments = "batch"

// elixirComments is the comment key of Elixir files, which share the erlang rule language
const elixirComments = "elixir"

// bicepComments is the comment key of Azure Bicep files, which take the cloud key rules among the k8s ones
const bicepComments = "bicep"

// xmlComments is the comment key of config files in XML: PAN-OS, .NET and property lists
const xmlComments = "xml"

// commentKey is the lineComment key of a file: its rule language, except for Elixir, Bicep and XML files
func commentKey(rel, lang string) string {
	switch ext := strings.ToLower(path.Ext(rel)); {
	case ext == ".bicep":
		return bicepComments
	case ext == ".kt" || ext == ".kts" || ext == ".scala":
		return kotlinComments
	case ext == ".bat" || ext == ".cmd":
		return batchComments
	case lang == ShellLanguage && isJenkinsfile(strings.ToLower(path.Base(rel))):
		return jenkinsComments
	case lang == ConfLanguage && (ext == ".xml" || ext == ".config" || ext == ".plist"):
		return xmlComments
	}
	if lang == "erlang" {
		if ext := strings.ToLower(path.Ext(rel)); ext == ".ex" || ext == ".exs" {
			return elixirComments
		}
	}
	return lang
}

// C preprocessor lines that only test or name symbols (#ifdef CALG_DES, #include <openssl/md5.h>); #define stays code.
var preprocessorRe = regexp.MustCompile(`^#\s*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif|undef|include|error|warning|pragma)\b`)

// Comment lines that are still code: Go compiler directives such as //go:debug tlsmlkem=0.
var directivePrefix = map[string]string{"go": "//go:"}

// Generated or bundled files skipped by name suffix.
var ignoreSuffixes = []string{".min.js", "-min.js", ".d.ts", ".pb.go", "_generated.go", ".designer.cs", ".g.cs", ".pb.h", ".pb.cc",
	//Dart code generators (json_serializable, freezed, mockito, protobuf, auto_route)
	".g.dart", ".freezed.dart", ".mocks.dart", ".pb.dart", ".gr.dart"}

// Test files by naming convention, skipped with the default ignores.
var testFileSuffixes = []string{
	"_test.go", "_test.py", "_test.c", "_test.cc", "_test.cpp", "_unittest.cc", "_unittest.cpp", "_tests.cpp", "_spec.rb", "_test.rb",
	//Common Test suites, EUnit modules and ExUnit files
	"_suite.erl", "_tests.erl", "_test.erl", "_test.exs",
	"_test.zig", "_tests.zig", "_test.dart",
	//busted specs
	"_spec.lua", "_test.lua",
}

// Test class suffixes matched case-sensitively: FooTest.java is a test, Latest.java and Init.java are not.
var testClassSuffixes = []string{"Test.java", "Tests.java", "IT.java", "Test.kt", "Tests.kt", "Test.cs", "Tests.cs", "Tests.swift"}

// jsTestName matches JavaScript and TypeScript test files named by the kind of test: service.integration-test.ts, api.e2e-spec.ts
var jsTestName = regexp.MustCompile(`\.[a-z0-9]+[-_](test|spec)\.[cm]?[jt]sx?$`)

// IsTestFile reports whether a file name follows a test naming convention.
func IsTestFile(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "test_") && (strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".rb")) || lower == "conftest.py" {
		return true
	}
	if Language(lower) == "javascript" && (strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.")) {
		return true
	}
	//gen-test-certs.sh, test.sh: keys made only for tests
	if Language(lower) == ShellLanguage && shellTestName.MatchString(lower) {
		return true
	}
	if jsTestName.MatchString(lower) {
		return true
	}
	for _, s := range testFileSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	for _, s := range testClassSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// shellTestName matches "test" or "tests" as a word of a script name: gen-test-certs.sh, run_tests.sh, not attest.sh
var shellTestName = regexp.MustCompile(`(^|[-_.])tests?([-_.]|$)`)

// TestDirs are the test and example folders among DefaultIgnoreDirs; "*tests" matches by suffix (jstests,
// mysql-test, Foo.Tests, foo_test), "test*" by prefix (testdata, test-ca, testhelpers, testing).
var TestDirs = []string{"test*", "__tests__", "fixtures", "__fixtures__", "regress", "regression", "regressions",
	"*tests", "*-test", "*_test", "*.test",
	"examples", "_examples", "samples", "demos", "unittest", "e2e",
	//benchmarks (cargo benches); not bench, a real tool name in frappe/bench
	"benches", "benchmark", "benchmarks",
	//demo keys; not the singular example, sample, demo or stub: Java packages com/example/demo, grpc stub are code
	"sample-keys", "sample_keys", "example-keys", "example_keys",
	//Perl and OpenResty Test::Nginx tests
	"t",
	//known-answer test data of crypto libraries: vectors, cryptography_vectors, wycheproof_testvectors, by content
	walk.TestVectorDirs,
	//fuzz targets and their seed inputs: fuzz, oss-fuzz, fuzz_targets, corpus
	"fuzz", "fuzzing", "fuzzer", "fuzzers", "*-fuzz", "*_fuzz", "fuzz_targets", "fuzz-targets", "corpus", "corpora", "*_corpus", "*-corpus"}

// OtherIgnoreDirs are the folders skipped by default that hold no project code: tools, dependencies, builds.
var OtherIgnoreDirs = []string{
	".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "__pycache__",
	".venv", "venv", "obj", "dist", "build", ".wrangler", "thirdparty", "3rdparty", "third-party",
	//bundled release copies: curl-8.23.0, boost_1_92_0
	walk.VersionedDirs,
	//bundled copies of known crypto libraries under their plain name: bitcoin src/secp256k1
	walk.BundledCryptoDirs,
}

// DefaultIgnoreDirs are skipped unless Options.NoDefaultIgnores is set.
var DefaultIgnoreDirs = append(append([]string{}, OtherIgnoreDirs...), TestDirs...)

// TestReason marks findings in test and example code when it is scanned with --tests: shown, not graded.
const TestReason = "test or example code: shown, not graded"

func init() {
	walk.CodeFile = func(name string) bool { return Language(name) != "" }
}

// IsTestPathIn is IsTestPath for a file below root on disk, which also looks into folders named like
// test vectors (walk.TestVectorDir)
func IsTestPathIn(root, rel string) bool {
	if IsTestPath(rel) {
		return true
	}
	parts := strings.Split(rel, "/")
	for i := range parts[:len(parts)-1] {
		if walk.TestVectorDir(filepath.Join(root, filepath.FromSlash(strings.Join(parts[:i+1], "/")))) {
			return true
		}
	}
	return false
}

// IsTestPath reports whether a slash path relative to the scan root is test or example code by its
// names alone: a file in one of TestDirs, or a test file by its name; IsTestPathIn also looks at content.
func IsTestPath(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, d := range parts[:len(parts)-1] {
		d = strings.ToLower(d)
		for _, t := range TestDirs {
			if t == d || strings.HasPrefix(t, "*") && strings.HasSuffix(d, t[1:]) || strings.HasSuffix(t, "*") && strings.HasPrefix(d, t[:len(t)-1]) {
				return true
			}
		}
	}
	return IsTestSource(rel)
}

// specLangs keep their tests in spec/ (RSpec, busted, Jasmine); in Go or Java a spec folder is often real code
var specLangs = map[string]bool{"ruby": true, "lua": true, "javascript": true}

// IsTestSource reports whether a source file is a test by its name, or a Ruby, Lua or JavaScript file in spec/
func IsTestSource(rel string) bool {
	parts := strings.Split(rel, "/")
	if IsTestFile(parts[len(parts)-1]) {
		return true
	}
	if specLangs[LanguageOf(rel)] {
		for _, d := range parts[:len(parts)-1] {
			if d = strings.ToLower(d); d == "spec" || d == "specs" {
				return true
			}
		}
	}
	return false
}

const (
	maxFileBytes    = 2 << 20
	maxConfigBytes  = 16 << 20
	keySizeLookdown = 3
	maxSnippetChars = 200
)

// bigConfigs are the endings of saved device configurations, which can be far larger than a source file
var bigConfigs = map[string]bool{".conf": true, ".cfg": true, ".rsc": true, ".scf": true, ".xml": true}

// sizeLimit is how large a file may be to be read
func sizeLimit(f walk.File) int64 {
	if bigConfigs[strings.ToLower(path.Ext(f.Rel))] {
		return maxConfigBytes
	}
	return maxFileBytes
}

// headOf is the start of a file that is too big to be read, enough to tell what it is
func headOf(abs string) []byte {
	f, err := os.Open(abs)
	if err != nil {
		return nil
	}
	defer f.Close()
	head := make([]byte, maxFileBytes)
	n, _ := io.ReadFull(f, head)
	return Decode(head[:n])
}

// marker starts a suppression comment
const marker = "qshift:ignore"

// suppressRe reads "qshift:ignore <rule-id>[,<rule-id>...] [until=YYYY-MM-DD] <reason>"; the id may be "*" or a list
var suppressRe = regexp.MustCompile(`qshift:ignore\s+([A-Za-z0-9*][A-Za-z0-9_*.,-]*)(?:\s+(.*))?`)

// Options control a source scan.
type Options struct {
	NoDefaultIgnores bool
	// Tests scans test files too (their findings are marked with TestReason by the caller)
	Tests      bool
	IgnoreDirs []string
	// Exclude skips files and folders by their slash path relative to the root
	Exclude func(rel string, dir bool) bool
	// OnSkip is told about folders and files left out because they cannot be read or are too big
	OnSkip func(rel string, err error)
	// OnFile is told the display language of every file scanned
	OnFile func(language string)
	// OnRead is told the path of every file scanned
	OnRead func(rel string)
	// OnWarn is told about suppression comments that name no known rule or give no reason
	OnWarn func(msg string)
	// Inventory rules run on the same files; what they match goes to OnInventory, never into the findings
	Inventory   *rules.Set
	OnInventory func([]model.Finding)
}

// Language returns the language of a file name, "" when not supported.
func Language(name string) string {
	return extLang[strings.ToLower(filepath.Ext(name))]
}

// Scan walks root and returns findings plus the number of files scanned.
func Scan(root string, set *rules.Set, opts Options) ([]model.Finding, int, error) {
	ignore := append([]string{}, opts.IgnoreDirs...)
	if !opts.NoDefaultIgnores {
		ignore = append(ignore, DefaultIgnoreDirs...)
	}

	list, err := walk.List(root, walk.Options{IgnoreDirs: ignore, Exclude: opts.Exclude, OnSkip: opts.OnSkip})
	if err != nil {
		return nil, 0, err
	}
	findings, files := ScanFiles(list, set, opts)
	return findings, files, nil
}

// ScanFiles scans the source and config files among files, a list from walk.List, and returns findings
// plus the number of files scanned. opts.IgnoreDirs and opts.Exclude are left to the list.
func ScanFiles(list []walk.File, set *rules.Set, opts Options) ([]model.Finding, int) {
	var wanted, templates []walk.File
	byContent := map[string]string{}
	for _, f := range list {
		name := f.Entry.Name()
		lang := LanguageOf(f.Rel)
		if lang == "" && path.Ext(name) == "" && f.Entry.Type().IsRegular() {
			if lang = scriptLanguage(f.Path); lang != "" {
				byContent[f.Rel] = lang
			}
		}
		maybe := false
		if lang == "" {
			lang = maybeByContent(strings.ToLower(name))
			maybe = lang != ""
		}
		if lang == "" || hasIgnoredSuffix(name) || (!opts.NoDefaultIgnores && !opts.Tests && IsTestSource(f.Rel)) || len(set.ForLanguage(lang)) == 0 {
			continue
		}
		if maybe {
			templates = append(templates, f)
			continue
		}
		wanted = append(wanted, f)
	}
	//most .json and .xml files are nothing the rules read: only the ones that are count as scanned or get a warning
	tooBig := func(rel string, err error) {
		if opts.OnSkip == nil {
			return
		}
		for _, f := range templates {
			if f.Rel == rel && knownContent(maybeByContent(strings.ToLower(f.Entry.Name())), headOf(f.Path)) {
				opts.OnSkip(rel, err)
			}
		}
	}
	walk.ReadLimits(templates, sizeLimit, tooBig, func(f walk.File, content []byte) {
		if lang := maybeByContent(strings.ToLower(f.Entry.Name())); knownContent(lang, Decode(content)) {
			byContent[f.Rel] = lang
			wanted = append(wanted, f)
		}
	})
	var findings []model.Finding
	var testMods []string
	files := 0
	walk.ReadLimits(wanted, sizeLimit, opts.OnSkip, func(f walk.File, content []byte) {
		lang := LanguageOf(f.Rel)
		if lang == "" {
			lang = byContent[f.Rel]
		}
		content = Decode(content)
		if bytes.IndexByte(content[:min(len(content), 8000)], 0) >= 0 || !hasTLSSettings(f.Rel, lang, content) {
			return
		}
		files++
		if opts.OnRead != nil {
			opts.OnRead(f.Rel)
		}
		if opts.OnFile != nil {
			shown := DisplayLanguage(f.Rel, lang)
			if lang == K8sLanguage && !IsManifest(content) {
				shown = langNames[ConfLanguage]
				if isCFN(content) {
					shown = "CloudFormation"
				} else if isCloudKey(content) {
					shown = "Cloud key request"
				}
			}
			opts.OnFile(shown)
		}
		found := ScanFile(f.Rel, lang, content, set.ForLanguage(lang))
		//the key scan reads files of these kinds itself, up to its size
		switch name := f.Entry.Name(); {
		case keyfiles.Wanted(name):
			if keyfiles.TooBig(f.Entry) {
				found = append(found, keyfiles.File(f.Rel, content, time.Now())...)
			}
		case !keyfiles.TestName.MatchString(name):
			found = append(found, keyfiles.Embedded(f.Rel, content, time.Now())...)
		}
		if lang == K8sLanguage {
			found = append(found, scanConfigMap(f.Rel, content, set.ForLanguage(ConfLanguage))...)
		}
		if lang == "rust" {
			found = rustInlineTests(found, content, opts.Tests, opts.NoDefaultIgnores)
			if !opts.NoDefaultIgnores {
				testMods = append(testMods, rustTestModules(f.Rel, content)...)
			}
		}
		findings = append(findings, found...)
		if opts.Inventory != nil && opts.OnInventory != nil {
			if inv := ScanFile(f.Rel, lang, content, opts.Inventory.ForLanguage(lang)); len(inv) > 0 {
				opts.OnInventory(inv)
			}
		}
		if opts.OnWarn != nil && bytes.Contains(content, []byte(marker)) {
			for _, w := range suppressionWarnings(f.Rel, SplitLines(content), set) {
				opts.OnWarn(w)
			}
		}
	})
	//test modules in their own files: #[cfg(test)] mod tests; in the parent
	if len(testMods) > 0 {
		findings = asTestCode(findings, opts.Tests, func(f model.Finding) bool {
			return strings.HasSuffix(f.Location.Path, ".rs") && inRustTestModule(f.Location.Path, testMods)
		})
	}
	SortFindings(findings)
	return findings, files
}

// ScanFile matches rules against one file's content.
func ScanFile(rel, lang string, content []byte, rs []*rules.Rule) []model.Finding {
	var active, gated []*rules.Rule
	imports := false
	gate := content
	//a PAN-OS configuration is read value by value, each with the elements around it
	var leaves []xmlLeaf
	if lang == ConfLanguage && isPanosXML(content) {
		leaves = xmlLeaves(string(content))
	}
	if lang == "rust" {
		if crates := rustAliasedCrates(content); crates != nil {
			gate = append(content[:len(content):len(content)], crates...)
		}
	}
	if lang == "python" {
		gate = append(content[:len(content):len(content)], pyImportLists(content)...)
	}
	for _, r := range rs {
		if r.Gate(gate) {
			gated = append(gated, r)
			imports = imports || len(r.Match.RequiresImport) > 0
		}
	}
	text := string(content)
	//code are the lines without comments: what cancels a match is looked for there; see: what the patterns read
	var lines, code, see, consts, sizeLines []string
	var comments, usedConsts []bool
	var calls map[int][]variant
	//constants and parameters are only followed in files that import a crypto API
	if imports && constLangs[lang] {
		lines = SplitLines(content)
		comments, code, see = splitComments(commentKey(rel, lang), lines)
		//key sizes are read from the lines with the constants put in, and parameters followed there
		sizeLines = see
		var used map[int]bool
		var more map[int][]string
		if consts, used, more = withConstants(lang, see, comments); consts != nil {
			//rules are picked on the text with the constants put in as well
			text += "\n" + strings.Join(consts, "\n")
			sizeLines = make([]string, len(lines))
			usedConsts = make([]bool, len(lines))
			for i := range lines {
				sizeLines[i] = see[i]
				if consts[i] != "" {
					sizeLines[i] = consts[i]
				}
				usedConsts[i] = used[i]
			}
		}
		bare := make([]string, len(lines))
		for i := range lines {
			bare[i] = withoutTail(sizeLines[i], see[i], code[i])
		}
		calls = withParams(lang, sizeLines, bare, comments)
		for i, texts := range more {
			if calls == nil {
				calls = map[int][]variant{}
			}
			for _, t := range texts {
				calls[i] = append(calls[i], variant{t, noteConst})
			}
		}
		if calls != nil {
			var b strings.Builder
			for _, vs := range calls {
				for _, v := range vs {
					b.WriteString("\n" + v.text)
				}
			}
			text += b.String()
		}
	}
	//the rules then see one value per line; fileLines and fileComments are the lines they come from
	var fileLines []string
	var fileComments []bool
	if leaves != nil {
		fileLines = SplitLines(content)
		fileComments = commentLines(xmlComments, fileLines)
		lines = make([]string, len(leaves))
		for i, l := range leaves {
			lines[i] = l.text()
		}
		code, see = lines, lines
		comments = make([]bool, len(lines))
		sizeLines = see
		text = strings.Join(lines, "\n")
	}
	if lines == nil && len(gated) > 0 {
		lines = SplitLines(content)
		comments, code, see = splitComments(commentKey(rel, lang), lines)
		sizeLines = see
	}
	//a call or setting that goes on over the next line; rules are picked on that text too
	routerFile := lang == ConfLanguage && strings.HasSuffix(strings.ToLower(rel), ".rsc")
	var joined map[int]string
	//of those, calls with their arguments below, and how many lines they take
	var args map[int]int
	if leaves == nil {
		joined, args = joinedLines(lang, routerFile, see, code, comments)
	}
	if len(joined) > 0 {
		var b strings.Builder
		for _, t := range joined {
			b.WriteString("\n" + t)
		}
		text += b.String()
	}
	lower := ""
	for _, r := range gated {
		if lower == "" && r.FoldsCase() {
			lower = strings.ToLower(text)
		}
		if r.MayMatch(text, lower) {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return nil
	}
	sc := &scopes{lines: code}
	var out []model.Finding
	//function of each line, read on the first match
	var names []string
	var protected map[int]bool
	for _, r := range active {
		if r.Match.Tunnel {
			protected = protectedLines(code, comments, leaves)
			break
		}
	}
	for i, line := range lines {
		if comments[i] {
			continue
		}
		//a shell or PowerShell command continued with \ or a backtick is matched as one line
		command, commandCode := "", ""
		if lang == ShellLanguage {
			command = continuedCommand(see, comments, i, rel)
			commandCode = continuedCommand(code, comments, i, rel)
		}
		for _, r := range active {
			col, text, viaConst, via := -1, see[i], false, ""
			//the argument lines below that belong to the matched call
			below := args[i]
			if r.Match.Tunnel && protected[i] {
				continue
			}
			switch {
			case command != "":
				//only matches that start on this line; the continued lines report their own
				if c := shellMatch(r, command, commandCode); c >= 0 && c < len(strings.TrimRight(line, " \t\r")) {
					col, text = c, command
				}
			case lang == ShellLanguage:
				col = shellMatch(r, see[i], code[i])
			default:
				//what cancels a match can stand in the arguments below
				col = r.MatchCode(see[i], code[i])
				if col >= 0 && below > 0 {
					if opensCall(code[i], col) {
						col = r.MatchCode(see[i], joined[i])
					} else {
						below = 0
					}
				}
				if col < 0 && lang == ConfLanguage && leaves == nil {
					col = statementMatch(r, code[i])
				}
				if t := joined[i]; col < 0 && t != "" {
					if c := r.MatchLine(t); c >= 0 && !matchesBelow(r, see, comments, i, args[i]) && c < len(strings.TrimRight(line, " \t\r")) {
						col, text = c, t
					}
				}
				if col < 0 && consts != nil && consts[i] != "" {
					if c := matchVariant(r, consts[i], code[i], see[i]); c >= 0 {
						col, text, viaConst = min(c, max(len(line)-1, 0)), consts[i], true
					}
				}
				if col < 0 {
					for _, v := range calls[i] {
						if c := matchVariant(r, v.text, code[i], see[i]); c >= 0 {
							col, text, via = indentOf(line), v.text, v.note
							break
						}
					}
				}
			}
			if col < 0 || (r.Match.Setting && usedConsts != nil && usedConsts[i]) {
				continue
			}
			if len(r.Match.NotInDocument) > 0 && sc.inDocument(r, i) {
				continue
			}
			if len(r.Match.NotInScope) > 0 && leaves == nil {
				if col = sc.match(r, text, i, col); col < 0 {
					continue
				}
			}
			if r.Match.Block && r.BlockCancelled(block(code, i)) {
				continue
			}
			//a word in a comment does not lower a finding; the report shows the line as it is in the file
			bare := withoutTail(text, see[i], code[i])
			if text == see[i] {
				bare, text = code[i], line
				if below > 0 {
					bare = joined[i]
				}
			}
			kind := model.KindSource
			if lang == ConfLanguage || lang == K8sLanguage {
				kind = model.KindConfig
			}
			f := model.Finding{
				RuleID:      r.ID,
				Kind:        kind,
				Location:    model.Location{Path: rel, Line: i + 1, Column: col + 1},
				Algorithm:   narrowAlgorithm(r.Finding.Algorithm, bare),
				Primitive:   r.Finding.Primitive,
				Level:       r.Level(),
				Confidence:  r.Finding.Confidence,
				Description: r.Description,
				CNSA2:       r.Finding.CNSA2,
				Fix:         r.Finding.Fix,
				FixDocURL:   r.Finding.FixDoc,
				Via:         r.Finding.Via,
				Snippet:     Snippet(text),
			}
			//the first two lines name a call with many: short, and the form baselines of older versions have
			if args[i] > 0 && text == joined[i] {
				f.Snippet = Snippet(strings.TrimRight(line, " \t\r") + strings.TrimSpace(lines[i+1]))
			}
			if viaConst {
				f.Snippet = Snippet(line)
				f.Description += " (algorithm or size from a constant in this file)"
			}
			if via != "" {
				f.Snippet = Snippet(line)
				f.Description += via
			}
			if lang == ShellLanguage {
				f.Snippet = Snippet(hideOptions(text))
			}
			if kind == model.KindConfig {
				if routerFile {
					f.Snippet = Snippet(hideSecrets(lines, i, text, true))
				} else {
					shown, at := text, col
					if leaves != nil {
						shown, at = fileLines[leaves[i].line], leaves[i].col
						f.Location.Line, f.Location.Column = leaves[i].line+1, at+1
					}
					shown, at = hideSecretsAt(window(shown, at))
					f.Snippet = Snippet(around(rel, shown, at))
				}
			}
			switch {
			case command != "":
				f.KeySize = r.KeySize(command)
			case via != "":
				f.KeySize = r.KeySize(text)
			default:
				f.KeySize = r.KeySize(keySizeWindow(sizeLines, i, below, r))
			}
			if f.Level == model.LevelCritical && model.WeakKeySize(f.Algorithm, f.KeySize) {
				f.Level = model.LevelHigh
				f.Description += fmt.Sprintf(" (%d bits: weak today)", f.KeySize)
			}
			if names == nil {
				names = funcNames(lang, lines, comments)
				if names == nil {
					names = make([]string, len(lines))
				}
			}
			if kind == model.KindSource {
				f.Function = names[i]
			}
			//downgrade patterns are written for the bare name, without a method's type
			if lvl, note, ok := r.DowngradeFor(bare, bareName(names[i])); ok && !(lang == "python" && otherCallCounts(r, bare)) {
				f.Level = lvl
				f.Description += " (" + note + ")"
			}
			reason, ok := suppression(lines, comments, i, r.ID)
			//a note behind the second line of a call
			for j := i + 1; !ok && (text == joined[i] || below > 0) && j <= i+noteLines(below) && j < len(lines); j++ {
				if below > 0 || strings.HasSuffix(text, strings.TrimSpace(code[j])) || j == i+1 {
					if m := suppressRe.FindStringSubmatch(lines[j]); m != nil && !comments[j] {
						reason, ok = suppression(lines[j:j+1], comments[j:j+1], 0, r.ID)
					}
				}
			}
			if leaves != nil {
				reason, ok = suppression(fileLines, fileComments, leaves[i].line, r.ID)
			}
			if ok {
				f.Suppressed = true
				f.SuppressReason = reason
			}
			if r.Inventory() {
				for _, name := range inventoryNames(r.Finding.Algorithm, text) {
					f.Algorithm = name
					out = append(out, f)
				}
				continue
			}
			out = append(out, f)
		}
	}
	return out
}

// wrappedValue is line i of a RouterOS export joined with the next ones when it breaks inside a value
// (hash-algorithm=\ or enc-algorithms=aes-256-cbc,\), or "" when it does not
func wrappedValue(lines []string, i int) string {
	t := strings.TrimRight(lines[i], " \t\r")
	if !strings.HasSuffix(t, `=\`) && !strings.HasSuffix(t, `,\`) {
		return ""
	}
	for j := i + 1; j < len(lines) && j < i+maxContinued && (strings.HasSuffix(t, `=\`) || strings.HasSuffix(t, `,\`)); j++ {
		t = t[:len(t)-1] + strings.TrimSpace(lines[j])
	}
	return t
}

// joinedLines gives for each line that goes on below the text of both: a call whose arguments start on the next line
// (Cipher.getInstance(\n "DES")), a chain, a value of a configuration
func joinedLines(lang string, routerFile bool, lines, code []string, comments []bool) (out map[int]string, args map[int]int) {
	out, args = map[int]string{}, map[int]int{}
	isCode := lang != ConfLanguage && lang != K8sLanguage && lang != ShellLanguage
	for i, line := range lines {
		if comments[i] {
			continue
		}
		joined := ""
		if t, n := openArguments(lang, code, comments, i); isCode && t != "" {
			joined, args[i] = t, n
		} else if t := strings.TrimRight(code[i], " \t\r"); strings.HasSuffix(t, "(") && i+1 < len(lines) && !comments[i+1] {
			joined = t + strings.TrimSpace(code[i+1])
		} else if t := strings.TrimRight(line, " \t\r"); strings.HasSuffix(t, "(") && i+1 < len(lines) && !comments[i+1] {
			joined = t + strings.TrimSpace(lines[i+1])
		} else if isCode {
			joined = joinedChain(code, comments, i)
		}
		if routerFile {
			joined = wrappedValue(lines, i)
		} else if lang == ConfLanguage {
			joined = joinedDirective(code, comments, i)
		}
		if joined != "" {
			out[i] = joined
		}
	}
	return out, args
}

// joinedChain is line i with the next ones when they go on with a call on it (MessageDigest\n.getInstance("MD5")),
// or "" when they do not
func joinedChain(lines []string, comments []bool, i int) string {
	t := strings.TrimRight(lines[i], " \t\r")
	if t == "" {
		return ""
	}
	joined := ""
	for j := i + 1; j < len(lines) && j <= i+2; j++ {
		next := strings.TrimSpace(lines[j])
		if comments[j] || !(strings.HasPrefix(next, ".") && !strings.HasPrefix(next, "..") || strings.HasPrefix(next, "::") || strings.HasPrefix(next, "?.") || strings.HasPrefix(next, "->")) {
			break
		}
		t += next
		joined = t
	}
	return joined
}

// pyImportLists gives each module of import a, b as c a line of its own, the form rules ask for (import random)
func pyImportLists(content []byte) []byte {
	var out []byte
	for _, m := range pyImportList.FindAllSubmatch(content, -1) {
		for _, part := range bytes.Split(m[1], []byte(",")) {
			out = append(append(out, "\nimport "...), bytes.TrimSpace(part)...)
		}
	}
	return append(out, '\n')
}

var (
	pyImportList = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w. \t]+(?:,[\w. \t]+)*)`)
	//an nginx directive whose value goes on below; the ; ends it
	apacheSSL = regexp.MustCompile(`(?i)^\s*SSL\w+\s`)
	nginxOpen = regexp.MustCompile(`^\s*(?:ssl|proxy_ssl|grpc_ssl|uwsgi_ssl)_\w+(?:\s+[^;{}=]*)?$`)
)

// joinedDirective is line i with the lines its value goes on over: a \ at the end (Apache), or no ; yet (nginx);
// "" when it ends on the line
func joinedDirective(lines []string, comments []bool, i int) string {
	t := strings.TrimRight(lines[i], " \t\r")
	nginx := nginxOpen.MatchString(t)
	if !nginx && !(strings.HasSuffix(t, `\`) && apacheSSL.MatchString(t)) {
		return ""
	}
	joined := ""
	for j := i + 1; j < len(lines) && j <= i+maxContinued; j++ {
		if comments[j] {
			continue
		}
		next := strings.TrimSpace(lines[j])
		if nginx && (next == "" || strings.ContainsAny(next, "{}=")) {
			return ""
		}
		t = strings.TrimRight(strings.TrimSuffix(t, `\`), " \t") + " " + next
		joined = t
		if nginx && strings.Contains(next, ";") || !nginx && !strings.HasSuffix(next, `\`) {
			return joined
		}
	}
	return ""
}

func isJenkinsfile(name string) bool {
	switch path.Ext(name) {
	case ".md", ".txt", ".rst", ".adoc", ".html", ".json", ".yml", ".yaml", ".xml":
		return false
	}
	return name == "jenkinsfile" || strings.HasPrefix(name, "jenkinsfile.") || strings.HasPrefix(name, "jenkinsfile-") || strings.HasSuffix(name, ".jenkinsfile")
}

const (
	//a call with one argument per line, as formatters write it
	maxArguments     = 12
	maxArgumentsText = 800
)

// statementInside is what a list of plain arguments does not have: a function body, the next statement
var statementInside = regexp.MustCompile(`;|=>|->|\bfunction\b|\bfunc\s*\(|\blambda\b`)

// openArguments is line i with the lines up to the one that closes the bracket it leaves open, or "" when it leaves
// none open, they are too many, hold more than arguments or are the parameters of a definition; lines counts the others
func openArguments(lang string, code []string, comments []bool, i int) (text string, lines int) {
	t := strings.TrimRight(code[i], " \t\r")
	if !strings.HasSuffix(t, "(") && !strings.HasSuffix(t, ",") || !strings.Contains(t, "(") {
		return "", 0
	}
	depth := openBrackets(t)
	if depth <= 0 {
		return "", 0
	}
	b := []byte(t)
	for j := i + 1; j < len(code) && j <= i+maxArguments; j++ {
		if comments[j] {
			continue
		}
		next := strings.TrimSpace(code[j])
		depth += openBrackets(next)
		if depth > 0 && statementInside.MatchString(next) || len(b)+len(next) > maxArgumentsText {
			return "", 0
		}
		if b[len(b)-1] == ',' {
			b = append(b, ' ')
		}
		b = append(b, next...)
		if depth <= 0 {
			if f, _ := parseDef(lang, strings.TrimRight(string(b), "; ")); f != nil {
				return "", 0
			}
			return string(b), j - i
		}
	}
	return "", 0
}

// openBrackets counts ( against ) outside quotes
func openBrackets(t string) int {
	n := 0
	var quote byte
	for k := 0; k < len(t); k++ {
		switch c := t[k]; {
		case quote != 0:
			if c == '\\' {
				k++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(':
			n++
		case c == ')':
			n--
		}
	}
	return n
}

// matchesBelow reports that one of the n lines with the arguments of line i matches by itself: it is reported there
func matchesBelow(r *rules.Rule, see []string, comments []bool, i, n int) bool {
	for j := i + 1; j <= i+n && j < len(see); j++ {
		if !comments[j] && r.MatchLine(see[j]) >= 0 {
			return true
		}
	}
	return false
}

// isDockerfile reports a Dockerfile by its name
func isDockerfile(rel string) bool {
	name := strings.ToLower(path.Base(rel))
	return strings.Contains(name, "dockerfile") || strings.Contains(name, "containerfile")
}

// labelOption is an option of a command that only describes something: --description "RSA signing key", or a step of a
// Jenkinsfile: sh label: 'make key', script: '...'
var labelOption = regexp.MustCompile(`(?i)(?:\s--?(?:description|label|title|message|comment|help|tags?)[= ]\s*|\b(?:label|description|title|message)\s*:\s*)(?:"[^"]*"|'[^']*'|[^\s"']+)`)

// shellMatch is MatchLine for a line with several commands: what one of them prints (keytool ... && echo "done")
// says nothing about the others
func shellMatch(r *rules.Rule, line, code string) int {
	if c := r.MatchCode(line, code); c >= 0 {
		return c
	}
	start := 0
	var quote byte
	try := func(end int) int {
		part := labelOption.ReplaceAllStringFunc(line[start:end], func(s string) string { return strings.Repeat(" ", len(s)) })
		if c := r.MatchLine(part); c >= 0 {
			return start + c
		}
		return -1
	}
	for k := 0; k < len(line); k++ {
		switch c := line[k]; {
		case quote != 0:
			if c == '\\' && quote == '"' {
				k++
			} else if c == quote {
				quote = 0
			}
		case c == '\\':
			k++
		case c == '"' || c == '\'':
			quote = c
		case c == ';' || c == '|' || c == '&' && line[max(k-1, 0)] != '>' && (k+1 >= len(line) || line[k+1] != '>'):
			if at := try(k); at >= 0 {
				return at
			}
			start = k + 1
		}
	}
	return try(len(line))
}

var notForSecurity = regexp.MustCompile(`usedforsecurity\s*=\s*False`)

// otherCallCounts reports a line with several calls of which one is not marked usedforsecurity=False
func otherCallCounts(r *rules.Rule, line string) bool {
	if !strings.Contains(line, "usedforsecurity") {
		return false
	}
	calls, open := 0, false
	for from := 0; from < len(line) && calls < maxScope; {
		c := r.MatchLine(line[from:])
		if c < 0 {
			break
		}
		calls++
		end := callEnd(line, from+c)
		open = open || !notForSecurity.MatchString(line[from+c:end])
		from = end
	}
	return open
}

// opensCall reports whether what starts at k opens a bracket that is still open at the end of the line. A call closed on
// it, or an option in somebody else's brackets, has nothing to do with the lines below.
func opensCall(line string, k int) bool {
	depth := 0
	var quote byte
	for ; k < len(line); k++ {
		switch c := line[k]; {
		case quote != 0:
			if c == '\\' {
				k++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth <= 0 {
				return false
			}
		}
	}
	return depth > 0
}

// noteLines is how many lines below a match a note for it is looked for
func noteLines(below int) int {
	if below > 0 {
		return below
	}
	return 2
}

// callEnd is the place behind the call that starts at k: getattr(hashlib, "md5")(x) has two lists of arguments
func callEnd(line string, k int) int {
	depth := 0
	var quote byte
	for ; k < len(line); k++ {
		switch c := line[k]; {
		case quote != 0:
			if c == '\\' {
				k++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth <= 0 && (k+1 >= len(line) || line[k+1] != '(') {
				return k + 1
			}
		}
	}
	return len(line)
}

// matchVariant is MatchCode for a line with a value put in
func matchVariant(r *rules.Rule, text, code, see string) int {
	return r.MatchCode(text, withoutTail(text, see, code))
}

// withoutTail is a variant of a line (with a constant put in) without the comment the line ends with
func withoutTail(text, line, code string) string {
	if tail, ok := strings.CutPrefix(line, code); ok && tail != "" {
		return strings.TrimSuffix(text, tail)
	}
	return text
}

// statementMatch is MatchLine for the statements of a configuration on one line: http { server { ssl_protocols SSLv3; } }
func statementMatch(r *rules.Rule, line string) int {
	line = strings.TrimRight(line, " \t\r\n")
	//two statements at least; "key = value ; comment" of an ini file is none
	first := strings.IndexByte(line, ';')
	if first < 0 || len(line) > maxArgumentsText*10 || !strings.Contains(line, "{") &&
		(first == len(line)-1 || first == 0 || line[first+1] != ' ' || line[first-1] == ' ' || line[first-1] == '\t') {
		return -1
	}
	line += ";"
	start := 0
	var quote byte
	for k := 0; k < len(line); k++ {
		switch c := line[k]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '{' || c == '}' || c == ';':
			end := k
			if c == ';' {
				end++
			}
			if at := r.MatchLine(line[start:end]); at >= 0 {
				return start + at
			}
			start = k + 1
		}
	}
	return -1
}

// maxContinued bounds how many continued lines make one shell command
const maxContinued = 20

// continuedCommand is line i joined with the lines it continues to (a trailing \ in shell, Dockerfiles and
// Makefiles, a trailing backtick in PowerShell, ^ in a .bat file), or "" when line i is not continued
func continuedCommand(lines []string, comments []bool, i int, rel string) string {
	docker := isDockerfile(rel)
	mark := "`"
	if commentKey(rel, ShellLanguage) == batchComments {
		mark = "^"
	}
	var b strings.Builder
	for j := i; j < len(lines) && j < i+maxContinued; j++ {
		if j > i && comments[j] {
			//Docker leaves comment lines inside a command out
			if docker {
				continue
			}
			break
		}
		t := strings.TrimRight(lines[j], " \t\r")
		next := mark != "^" && strings.HasSuffix(t, "\\") || strings.HasSuffix(t, mark)
		if j == i && !next {
			return ""
		}
		if next {
			t = t[:len(t)-1]
		}
		if j > i {
			b.WriteByte(' ')
			t = strings.TrimSpace(t)
		}
		b.WriteString(t)
		if !next {
			break
		}
	}
	return b.String()
}

// block is line i plus the following lines up to where the brackets opened on it close again
func block(lines []string, i int) string {
	depth := 0
	end := i
	for ; end < len(lines) && end < i+rules.MaxBlockLines; end++ {
		for _, c := range lines[end] {
			switch c {
			case '{', '[', '(':
				depth++
			case '}', ']', ')':
				depth--
			}
		}
		if depth <= 0 {
			break
		}
	}
	return strings.Join(lines[i:min(end+1, len(lines))], "\n")
}

// keySizeWindow is the matched line plus a few following lines, cut before the next match of the same rule.
func keySizeWindow(lines []string, i, more int, r *rules.Rule) string {
	end := min(i+1, len(lines))
	for end < len(lines) && end <= i+more+keySizeLookdown && r.MatchLine(lines[end]) < 0 {
		end++
	}
	return strings.Join(lines[i:end], "\n")
}

// IsGenerated reports a minified or generated source file, which is not scanned.
func IsGenerated(rel string) bool {
	return LanguageOf(rel) != "" && hasIgnoredSuffix(path.Base(rel))
}

func hasIgnoredSuffix(name string) bool {
	lower := strings.ToLower(name)
	for _, s := range ignoreSuffixes {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	return false
}

func isCommentLine(lang, line string) bool {
	t := strings.TrimSpace(line)
	if lang == batchComments {
		t = strings.ReplaceAll(strings.ToLower(strings.TrimLeft(t, "@ \t")), "\t", " ") + " "
	}
	if d := directivePrefix[lang]; d != "" && strings.HasPrefix(t, d) {
		return false
	}
	for _, p := range lineComment[lang] {
		if strings.HasPrefix(t, p) && !(lang == "php" && strings.HasPrefix(t, "#[")) {
			return true
		}
	}
	return lang == "c" && preprocessorRe.MatchString(t)
}

// commentLines marks the lines that are whole comments: line comments, and the lines of /* */ blocks
func commentLines(lang string, lines []string) []bool {
	return readComments(lang, lines, func(int, []span) {})
}

// readComments is commentLines that also tells where the comments on a line of code are (places in the trimmed line)
func readComments(lang string, lines []string, cut func(i int, spans []span)) []bool {
	out := make([]bool, len(lines))
	blocks := false
	for _, p := range lineComment[lang] {
		blocks = blocks || p == "/*"
	}
	luaClose, inXML := "", false
	scanner := newBlockScanner(lang, lines)
	var pp ifStack
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if lang == "c" && !scanner.inBlock && scanner.raw == "" {
			//code that never compiles (#if 0) is not a use
			if pp.directive(t) || pp.dead() {
				out[i] = true
				continue
			}
		}
		switch {
		case lang == xmlComments:
			out[i], inXML = xmlCommentLine(t, inXML)
		case lang == "lua":
			out[i], luaClose = luaCommentLine(t, luaClose)
		case blocks:
			//#endif in a C++ raw string is text
			free := !scanner.inBlock && !(lang == "c" && scanner.raw != "")
			out[i] = scanner.line(i, t) || free && !strings.HasPrefix(t, "/*") && isCommentLine(lang, line)
			if d := directivePrefix[lang]; !out[i] && len(scanner.cut) > 0 && (d == "" || !strings.HasPrefix(t, d)) {
				cut(i, scanner.cut)
			}
		default:
			out[i] = isCommentLine(lang, line)
		}
	}
	return out
}

// ifStack follows C preprocessor conditionals to find code that never compiles: the body of #if 0 up to its
// #elif, #else or #endif, and everything after the branch of an #if 1; nested and unknown conditions are followed
type ifStack []ifFrame

type ifFrame struct {
	//taken: an earlier branch always compiles; dead: the branch we are in never does
	taken, dead bool
}

var condRe = regexp.MustCompile(`^#\s*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b(.*)$`)

// directive reads a conditional line and reports whether it was one
func (s *ifStack) directive(t string) bool {
	m := condRe.FindStringSubmatch(t)
	if m == nil {
		return false
	}
	n := len(*s)
	switch m[1] {
	case "if", "ifdef", "ifndef":
		v := 0
		if m[1] == "if" {
			v = constCond(m[2])
		}
		*s = append(*s, ifFrame{taken: v > 0, dead: v < 0})
	case "elif", "elifdef", "elifndef":
		if n == 0 {
			return true
		}
		f := &(*s)[n-1]
		v := 0
		if m[1] == "elif" {
			v = constCond(m[2])
		}
		f.dead = f.taken || v < 0
		f.taken = f.taken || v > 0
	case "else":
		if n > 0 {
			f := &(*s)[n-1]
			f.dead = f.taken
		}
	case "endif":
		if n > 0 {
			*s = (*s)[:n-1]
		}
	}
	return true
}

// dead reports whether the current line sits in a branch that never compiles
func (s ifStack) dead() bool {
	for _, f := range s {
		if f.dead {
			return true
		}
	}
	return false
}

// constCond is 1 for a condition that is always true (1, true), -1 for always false (0, false), 0 when it depends on the build
func constCond(expr string) int {
	if i := strings.Index(expr, "//"); i >= 0 {
		expr = expr[:i]
	}
	if i := strings.Index(expr, "/*"); i >= 0 {
		expr = expr[:i]
	}
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	switch expr {
	case "0", "false":
		return -1
	case "1", "true":
		return 1
	}
	return 0
}

// xmlCommentLine reports whether a trimmed XML line holds nothing but comment, given whether a comment is open
// before it, and whether one is open after it
func xmlCommentLine(t string, open bool) (bool, bool) {
	comment, code := open, false
	for t != "" {
		if open {
			end := strings.Index(t, "-->")
			if end < 0 {
				return !code, true
			}
			t, open = strings.TrimSpace(t[end+len("-->"):]), false
			continue
		}
		start := strings.Index(t, "<!--")
		if start < 0 {
			return false, false
		}
		comment, open = true, true
		code = code || strings.TrimSpace(t[:start]) != ""
		t = t[start+len("<!--"):]
	}
	return comment && !code, open
}

// luaOpen matches the start of a Lua block comment: --[[ or --[==[, closed by ]] or ]==] of the same level
var luaOpen = regexp.MustCompile(`^\[(=*)\[`)

// luaCommentLine reports whether a trimmed Lua line is all comment, given the close string of a block
// comment still open before it ("" when none), and returns the close string still open after it
func luaCommentLine(t, open string) (bool, string) {
	code, comment := false, open != ""
	for {
		if open != "" {
			comment = true
			j := strings.Index(t, open)
			if j < 0 {
				return !code, open
			}
			t, open = strings.TrimSpace(t[j+len(open):]), ""
			continue
		}
		k := luaDashes(t)
		if k < 0 {
			return comment && !code && t == "", ""
		}
		code = code || strings.TrimSpace(t[:k]) != ""
		m := luaOpen.FindStringSubmatch(t[k+2:])
		if m == nil {
			return !code, ""
		}
		open = "]" + m[1] + "]"
		t = t[k+2+len(m[0]):]
	}
}

// luaDashes returns the index of the first -- outside a quoted string, -1 when none
func luaDashes(t string) int {
	var q byte
	for i := 0; i < len(t); i++ {
		switch c := t[i]; {
		case q != 0:
			if c == '\\' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '-' && i+1 < len(t) && t[i+1] == '-':
			return i
		}
	}
	return -1
}

// suppression looks for "qshift:ignore <rule-id|*> <reason>" on the line, or on a comment line right above
func suppression(lines []string, comments []bool, i int, ruleID string) (string, bool) {
	for _, j := range []int{i, i - 1} {
		if j < 0 || (j < i && !comments[j]) {
			continue
		}
		m := suppressRe.FindStringSubmatch(lines[j])
		if m == nil || !suppresses(m[1], ruleID) {
			continue
		}
		date, reason := until.FromReason(suppressReason(m[2]))
		//a bad or past date does not suppress; suppressionWarnings says why
		if date != "" && (until.Check(date) != nil || until.Expired(date)) {
			continue
		}
		if reason == "" {
			reason = "no reason given"
		}
		if date != "" {
			reason += " (until " + date + ")"
		}
		return reason, true
	}
	return "", false
}

func suppresses(ids, ruleID string) bool {
	for _, id := range strings.Split(ids, ",") {
		if id == ruleID || id == "*" {
			return true
		}
	}
	return false
}

func suppressReason(s string) string {
	s = strings.TrimSpace(s)
	for _, end := range []string{"*/", "-->", "%>", "?>"} {
		s = strings.TrimSpace(strings.TrimSuffix(s, end))
	}
	return s
}

// suppressionWarnings lists suppression comments that name a rule the set does not have or give no reason
func suppressionWarnings(rel string, lines []string, set *rules.Set) []string {
	var out []string
	for i, line := range lines {
		m := suppressRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, id := range strings.Split(m[1], ",") {
			if id != "*" && id != "" && set.Get(id) == nil {
				out = append(out, fmt.Sprintf("%s:%d: %s names unknown rule %q", rel, i+1, marker, id))
			}
		}
		date, reason := until.FromReason(suppressReason(m[2]))
		if reason == "" {
			out = append(out, fmt.Sprintf("%s:%d: %s %s gives no reason", rel, i+1, marker, m[1]))
		}
		if date == "" {
			continue
		}
		if err := until.Check(date); err != nil {
			out = append(out, fmt.Sprintf("%s:%d: %s %s: %v, so it suppresses nothing", rel, i+1, marker, m[1], err))
		} else if until.Expired(date) {
			out = append(out, fmt.Sprintf("%s:%d: %s %s expired on %s: the finding counts again", rel, i+1, marker, m[1], date))
		}
	}
	return out
}

// SplitLines splits text into lines without their line endings.
func SplitLines(content []byte) []string {
	lines := strings.Split(string(content), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

// Decode gives the text of a file as UTF-8, see walk.Decode.
func Decode(content []byte) []byte { return walk.Decode(content) }

// Snippet is a trimmed source line cut to a readable length, never inside a UTF-8 character.
func Snippet(line string) string {
	s := strings.TrimSpace(line)
	if len(s) > maxSnippetChars {
		cut := maxSnippetChars
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// SortFindings orders by path, line, column, rule id.
func SortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i].Location, fs[j].Location
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return fs[i].RuleID < fs[j].RuleID
	})
}
