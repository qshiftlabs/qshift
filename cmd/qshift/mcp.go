package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/qshiftlabs/qshift/deadlines"
	"github.com/qshiftlabs/qshift/internal/model"
)

// maxToolText caps the text one tool call returns, so a big scan does not fill the model's context
const maxToolText = 60000

// maxProbeTargets keeps one probe call to a size that answers within a minute or two
const maxProbeTargets = 20

// maxToolFindings caps the findings listed in a tool's structured result; the counts cover all
const maxToolFindings = 100

// toolRunner runs one tool call; tests swap it
var toolRunner func(args []string, stdout, stderr io.Writer) int

func init() {
	//set here, not above: run reaches cmdMCP, which would make an initialization cycle
	toolRunner = run
}

// mcpVersions are the protocol versions the server speaks, newest first
var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTool struct {
	Name         string         `json:"name"`
	Title        string         `json:"title,omitempty"`
	Description  string         `json:"description"`
	InputSchema  map[string]any `json:"inputSchema"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

var profileProp = map[string]any{"type": "string", "enum": []string{"cnsa2", "nist", "eu", "sa"},
	"description": "grading profile: cnsa2 (NSA CNSA 2.0, default), nist (NIST FIPS 203, 204, 205), eu (ECCG ACM 3.0) or sa (Saudi NCA NCS-2:2026)"}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func object(props map[string]any, required ...string) map[string]any {
	o := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

var levels = []string{"critical", "high", "medium", "info", "ok"}

// findingsSchema is the structured result of scan and probe
var findingsSchema = object(map[string]any{
	"grade":        strProp("A+ to F; missing when nothing could be graded"),
	"profile":      strProp("grading profile used: cnsa2, nist, eu or sa"),
	"filesScanned": intProp("files read (scan only)"),
	"counts": object(map[string]any{
		"critical": intProp("quantum-vulnerable"),
		"high":     intProp("weak today"),
		"medium":   intProp("below the profile"),
		"info":     intProp("notes"),
		"ok":       intProp("ready"),
	}, levels...),
	"findingsTotal": intProp("findings in all, suppressed ones left out"),
	"placesToFix":   intProp("places the findings to fix are in: a function, config file, dependency or server each; several findings in one place are one change"),
	"truncated":     map[string]any{"type": "boolean", "description": "true when findings lists only the first part"},
	"findings": map[string]any{"type": "array", "description": "the findings, at most 100; explain gives the details of a ruleId",
		"items": object(map[string]any{
			"ruleId":    strProp("rule id, for the explain tool"),
			"level":     map[string]any{"type": "string", "enum": levels},
			"algorithm": strProp("algorithm found, e.g. RSA or MD5"),
			"keySize":   intProp("key size in bits, when known"),
			"path":      strProp("file, relative to the scanned folder"),
			"line":      intProp("line in the file"),
			"function":  strProp("function the finding is in, when known"),
			"endpoint":  strProp("server, for probe findings"),
			"waitingOn": strProp("why the fix waits on others (a library, a standard), when it does"),
		}, "ruleId", "level", "algorithm")},
}, "counts", "findingsTotal", "truncated", "findings")

var mcpTools = []mcpTool{
	{
		Name:  "scan",
		Title: "Scan code for weak and quantum-vulnerable cryptography",
		Description: "Scan a local folder or file for cryptography that is quantum-vulnerable or weak today: source code, " +
			"dependency manifests and lock files, certificates and keys, server config files. A container image saved with " +
			"docker save or podman save (.tar) is unpacked to a temporary folder and scanned with its installed packages. " +
			"Returns the grade (A+ to F), the findings with file and line, and how to fix each. Reads .qshift.yml from the folder.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"path":    strProp("folder, file or saved container image to scan: absolute, ~/..., or relative to where qshift runs"),
			"profile": profileProp,
			"tests":   map[string]any{"type": "boolean", "description": "also show findings in test and example code (not graded)"},
			"staged":  map[string]any{"type": "boolean", "description": "only the files staged for the next git commit"},
		}, "required": []string{"path"}},
		OutputSchema: findingsSchema,
		Annotations:  readOnly(false),
	},
	{
		Name:        "explain",
		Title:       "Explain a qshift finding",
		Description: "Explain a qshift rule id from a finding: what it means, how urgent it is, and how to fix it, with an example.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"rule": strProp("rule id, for example py-cryptography-rsa-keygen or tls-no-pq-kex"),
		}, "required": []string{"rule"}},
		OutputSchema: object(map[string]any{
			"rule": strProp("the rule id asked for"),
			"text": strProp("what it means, how urgent it is, how to fix it"),
		}, "rule", "text"),
		Annotations: readOnly(false),
	},
	{
		Name:  "deadlines",
		Title: "Post-quantum deadlines",
		Description: "List the dated post-quantum steps of governments, standards bodies and vendors (US CNSA 2.0 and NIST, EU, UK, " +
			"Germany, Canada, Australia, Japan and more, plus browser and CA/Browser Forum dates), each with its source. " +
			"Upcoming dates only unless all is true.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"where": strProp("only items whose country, region, body or vendor contains this text, e.g. European Union, NIST or Google"),
			"kind":  map[string]any{"type": "string", "enum": []string{"requirement", "in effect", "recommendation", "vendor goal"}, "description": "only this kind of date"},
			"all":   map[string]any{"type": "boolean", "description": "also list dates that have passed"},
		}},
		OutputSchema: object(map[string]any{
			"checked": strProp("date the country and vendor dates were last checked against their sources"),
			"items": map[string]any{"type": "array", "items": object(map[string]any{
				"date":         strProp("YYYY, YYYY-MM or YYYY-MM-DD"),
				"jurisdiction": strProp("country, region or vendor"),
				"body":         strProp("who set the date"),
				"document":     strProp("source document"),
				"kind":         map[string]any{"type": "string", "enum": []string{"requirement", "in effect", "recommendation", "vendor goal"}},
				"scope":        strProp("what it applies to"),
				"text":         strProp("what is due"),
				"url":          strProp("source link"),
			}, "date", "jurisdiction", "body", "kind", "text", "url")},
		}, "checked", "items"),
		Annotations: readOnly(false),
	},
	{
		Name:  "probe",
		Title: "Check live TLS and SSH servers",
		Description: "Connect to live servers and check their TLS or SSH setup: post-quantum key exchange, certificate, " +
			"protocol versions. Targets: host[:port] (TLS, 443), ssh://host[:port], smtp://, imap://, pop3://, postgres://, ldap://, ftp://host[:port]. " +
			"At most 20 per call.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": maxProbeTargets, "description": "servers to check"},
			"profile": profileProp,
		}, "required": []string{"targets"}},
		OutputSchema: findingsSchema,
		Annotations:  readOnly(true),
	},
	{
		Name:  "logs",
		Title: "Post-quantum share of a server's clients, from its access log",
		Description: "Read local web server access logs (nginx with $ssl_curve and $ssl_curves in its log_format, or any log whose lines " +
			"carry the TLS group name or hex id such as 0x11ec) and count how many connections got post-quantum key exchange, " +
			"which classic groups the rest got, how many clients offered post-quantum, and which clients (browser and version, " +
			"curl, Go, Python, Java, bots) are still classic. .gz files are read too. Nothing leaves the computer.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": maxLogFiles, "description": "log files: absolute, ~/..., or relative to where qshift runs"},
			"top":   intProp("client families to list, default 10"),
		}, "required": []string{"paths"}},
		OutputSchema: object(map[string]any{
			"lines":       intProp("lines read"),
			"withGroup":   intProp("lines that named the group the connection got"),
			"postQuantum": intProp("connections with a post-quantum or hybrid group"),
			"groups": map[string]any{"type": "array", "items": object(map[string]any{
				"name":  strProp("group, e.g. X25519MLKEM768 or x25519"),
				"kind":  map[string]any{"type": "string", "enum": []string{"pq", "classic"}},
				"count": intProp("connections"),
			}, "name", "kind", "count")},
			"offered":                      intProp("lines that logged the groups the client offered"),
			"offeredPostQuantum":           intProp("of those, clients that offered a post-quantum group"),
			"offeredPostQuantumGotClassic": intProp("of those, connections that still got a classic group: the server side is at fault"),
			"clients": map[string]any{"type": "array", "items": object(map[string]any{
				"name":        strProp("client family from the User-Agent"),
				"total":       intProp("connections"),
				"postQuantum": intProp("connections with a post-quantum group"),
				"classic":     intProp("connections with a classic group"),
			}, "name", "total", "postQuantum", "classic")},
		}, "lines", "withGroup", "postQuantum", "groups"),
		Annotations: readOnly(false),
	},
}

const maxLogFiles = 20

func readOnly(openWorld bool) map[string]any {
	return map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": openWorld}
}

// cmdMCP serves the Model Context Protocol over stdin and stdout, so an AI coding tool can run scan,
// explain, probe, deadlines and logs. Messages are JSON-RPC 2.0, one per line.
func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: qshift mcp (started by an MCP client, talks on stdin and stdout)")
		return exitError
	}
	in := bufio.NewScanner(stdin)
	in.Buffer(make([]byte, 64*1024), 8<<20)
	enc := json.NewEncoder(stdout)
	var mu sync.Mutex
	broken := false
	cancelled := map[string]bool{}
	send := func(v map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if err := enc.Encode(v); err != nil {
			broken = true
		}
	}
	answer := func(req mcpRequest, result any, rpcErr *mcpError) {
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rpcErr != nil {
			resp["error"] = rpcErr
		} else {
			resp["result"] = result
		}
		mu.Lock()
		skip := cancelled[string(req.ID)]
		delete(cancelled, string(req.ID))
		mu.Unlock()
		if !skip {
			send(resp)
		}
	}
	//tool calls run side by side, so a ping or a cancel is answered while a scan runs
	var calls sync.WaitGroup
	for in.Scan() {
		line := bytes.TrimSpace(in.Bytes())
		if len(line) == 0 {
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal(line, &req); err != nil {
			send(map[string]any{"jsonrpc": "2.0", "id": nil, "error": mcpError{-32700, "parse error"}})
			continue
		}
		if req.JSONRPC != "2.0" || req.Method == "" {
			id := any(nil)
			if len(req.ID) > 0 {
				id = req.ID
			}
			send(map[string]any{"jsonrpc": "2.0", "id": id, "error": mcpError{-32600, "invalid request: needs jsonrpc 2.0 and a method"}})
			continue
		}
		//notifications get no answer; a cancelled call gets none either
		if len(req.ID) == 0 {
			if req.Method == "notifications/cancelled" {
				var p struct {
					RequestID json.RawMessage `json:"requestId"`
				}
				if json.Unmarshal(req.Params, &p) == nil && len(p.RequestID) > 0 {
					mu.Lock()
					cancelled[string(p.RequestID)] = true
					mu.Unlock()
				}
			}
			continue
		}
		if req.Method == "tools/call" {
			calls.Add(1)
			go func(req mcpRequest) {
				defer calls.Done()
				result, rpcErr := mcpHandle(req)
				answer(req, result, rpcErr)
			}(req)
			continue
		}
		result, rpcErr := mcpHandle(req)
		answer(req, result, rpcErr)
	}
	calls.Wait()
	if err := in.Err(); err != nil {
		fmt.Fprintln(stderr, "qshift mcp:", err)
		return exitError
	}
	if broken {
		return exitError
	}
	return exitOK
}

func mcpHandle(req mcpRequest) (any, *mcpError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		//answer the client's version when it is one we speak, else our newest
		v := mcpVersions[0]
		for _, known := range mcpVersions {
			if p.ProtocolVersion == known {
				v = known
			}
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "qshift", "version": version},
			"instructions": "qshift finds cryptography that a quantum computer will break (RSA, ECC, Diffie-Hellman) and " +
				"cryptography that is weak today. Use scan on a project folder, explain on a rule id from a finding, probe on a server, " +
				"logs on a web server access log to see how many clients already get post-quantum key exchange.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpTools}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &mcpError{-32602, "bad params"}
		}
		if !knownTool(p.Name) {
			return nil, &mcpError{-32602, fmt.Sprintf("unknown tool %q", p.Name)}
		}
		args, err := mcpArgs(p.Name, p.Arguments)
		//bad arguments go back as a tool error, so the model can read it and call again
		if err != nil {
			return toolText(err.Error(), true), nil
		}
		//scan and probe also write JSON, read back for the structured result
		jsonPath := ""
		if p.Name == "scan" || p.Name == "probe" {
			f, err := os.CreateTemp("", "qshift-mcp-*.json")
			if err != nil {
				return toolText("temporary file: "+err.Error(), true), nil
			}
			jsonPath = f.Name()
			f.Close()
			defer os.Remove(jsonPath)
			args = append([]string{args[0], "--json", jsonPath}, args[1:]...)
		}
		var out, errOut bytes.Buffer
		code := toolRunner(args, &out, &errOut)
		text := strings.TrimSpace(out.String())
		if e := strings.TrimSpace(errOut.String()); e != "" {
			text = strings.TrimSpace(text + "\n\n" + e)
		}
		if len(text) > maxToolText {
			cut := maxToolText
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
			text = text[:cut] + "\n... (cut; scan a smaller folder or run qshift in a terminal for the rest)"
		}
		res := toolText(text, code == exitError)
		if sc := structured(p.Name, args, jsonPath, code, text); sc != nil {
			res["structuredContent"] = sc
		}
		return res, nil
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil, nil
	}
	return nil, &mcpError{-32601, "method not found: " + req.Method}
}

func toolText(text string, isError bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
}

// structured is the result of a tool call that matches the tool's outputSchema, nil when there is none
func structured(tool string, args []string, jsonPath string, code int, text string) map[string]any {
	switch tool {
	case "scan", "probe":
		b, err := os.ReadFile(jsonPath)
		if err != nil || len(b) == 0 {
			return nil
		}
		var r model.ScanResult
		if json.Unmarshal(b, &r) != nil {
			return nil
		}
		return findingsResult(&r)
	case "explain":
		if code == exitError {
			return nil
		}
		return map[string]any{"rule": args[len(args)-1], "text": text}
	case "deadlines":
		var out bytes.Buffer
		if toolRunner(append(args, "--format=json"), &out, io.Discard) == exitError {
			return nil
		}
		var d struct {
			Checked string           `json:"checked"`
			Items   []deadlines.Item `json:"items"`
		}
		if json.Unmarshal(out.Bytes(), &d) != nil {
			return nil
		}
		if d.Items == nil {
			d.Items = []deadlines.Item{}
		}
		return map[string]any{"checked": d.Checked, "items": d.Items}
	case "logs":
		var out bytes.Buffer
		if toolRunner(append([]string{"logs", "--format=json"}, args[1:]...), &out, io.Discard) == exitError {
			return nil
		}
		var r map[string]any
		if json.Unmarshal(out.Bytes(), &r) != nil {
			return nil
		}
		return r
	}
	return nil
}

func findingsResult(r *model.ScanResult) map[string]any {
	counts := map[string]int{}
	for _, l := range levels {
		counts[l] = 0
	}
	list := []map[string]any{}
	total := 0
	for _, f := range r.Findings {
		if f.Suppressed {
			continue
		}
		if _, ok := counts[string(f.Level)]; !ok {
			continue
		}
		total++
		counts[string(f.Level)]++
		if len(list) == maxToolFindings {
			continue
		}
		item := map[string]any{"ruleId": f.RuleID, "level": string(f.Level), "algorithm": f.Algorithm}
		if f.KeySize > 0 {
			item["keySize"] = f.KeySize
		}
		if f.Location.Path != "" {
			item["path"] = f.Location.Path
		}
		if f.Location.Line > 0 {
			item["line"] = f.Location.Line
		}
		if f.Function != "" {
			item["function"] = f.Function
		}
		if f.Location.Endpoint != "" {
			item["endpoint"] = f.Location.Endpoint
		}
		if f.WaitingOn != "" {
			item["waitingOn"] = f.WaitingOn
		}
		list = append(list, item)
	}
	sc := map[string]any{"counts": counts, "findingsTotal": total, "placesToFix": len(r.Places()), "truncated": total > len(list), "findings": list}
	if r.Grade != "" {
		sc["grade"] = r.Grade
	}
	if r.Profile != "" {
		sc["profile"] = r.Profile
	}
	if r.FilesScanned > 0 {
		sc["filesScanned"] = r.FilesScanned
	}
	return sc
}

func knownTool(name string) bool {
	for _, t := range mcpTools {
		if t.Name == name {
			return true
		}
	}
	return false
}

// expandHome turns ~ and ~/x into the home folder, as a shell would
func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, p[1:])
}

// mcpArgs turns a tool call into qshift arguments; only flags that write nothing are possible
func mcpArgs(tool string, raw json.RawMessage) ([]string, error) {
	var a struct {
		Path    string   `json:"path"`
		Profile string   `json:"profile"`
		Tests   bool     `json:"tests"`
		Staged  bool     `json:"staged"`
		Rule    string   `json:"rule"`
		Targets []string `json:"targets"`
		Where   string   `json:"where"`
		Kind    string   `json:"kind"`
		All     bool     `json:"all"`
		Paths   []string `json:"paths"`
		Top     int      `json:"top"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("bad arguments: %v", err)
		}
	}
	profile := func(args []string) []string {
		if a.Profile != "" {
			args = append(args, "--profile", a.Profile)
		}
		return args
	}
	switch tool {
	case "scan":
		if a.Path == "" {
			return nil, fmt.Errorf("path is required: the folder or file to scan")
		}
		args := profile([]string{"scan", "--format", "text"})
		if a.Tests {
			args = append(args, "--tests")
		}
		if a.Staged {
			args = append(args, "--staged")
		}
		//"--" keeps a path that starts with "-" from being read as a flag
		return append(args, "--", expandHome(a.Path)), nil
	case "explain":
		if a.Rule == "" || strings.HasPrefix(a.Rule, "-") {
			return nil, fmt.Errorf("rule is required: the rule id in brackets in a finding, for example py-cryptography-rsa-keygen")
		}
		return []string{"explain", a.Rule}, nil
	case "deadlines":
		args := []string{"deadlines", "--where=" + a.Where, "--kind=" + a.Kind}
		if a.All {
			args = append(args, "--all")
		}
		return args, nil
	case "probe":
		if len(a.Targets) == 0 {
			return nil, fmt.Errorf("targets is required: a list such as [\"example.com\", \"ssh://example.com\"]")
		}
		if len(a.Targets) > maxProbeTargets {
			return nil, fmt.Errorf("at most %d targets per call, got %d", maxProbeTargets, len(a.Targets))
		}
		for _, t := range a.Targets {
			if strings.HasPrefix(t, "-") {
				return nil, fmt.Errorf("bad target %q", t)
			}
		}
		return append(profile([]string{"probe", "--format", "text"}), a.Targets...), nil
	case "logs":
		if len(a.Paths) == 0 {
			return nil, fmt.Errorf("paths is required: a list such as [\"/var/log/nginx/pq.log\"]")
		}
		if len(a.Paths) > maxLogFiles {
			return nil, fmt.Errorf("at most %d files per call, got %d", maxLogFiles, len(a.Paths))
		}
		args := []string{"logs"}
		if a.Top > 0 {
			args = append(args, "--top", strconv.Itoa(a.Top))
		}
		args = append(args, "--")
		for _, p := range a.Paths {
			//stdin carries the MCP messages, so "-" is not a log here
			if p == "" || p == "-" {
				return nil, fmt.Errorf("bad path %q: name a log file", p)
			}
			args = append(args, expandHome(p))
		}
		return args, nil
	}
	return nil, fmt.Errorf("unknown tool %q", tool)
}
