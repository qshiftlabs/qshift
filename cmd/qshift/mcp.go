package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// maxToolText caps the text one tool call returns, so a big scan does not fill the model's context
const maxToolText = 60000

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
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

var profileProp = map[string]any{"type": "string", "enum": []string{"cnsa2", "nist", "eu"},
	"description": "grading profile: cnsa2 (NSA CNSA 2.0, default), nist (NIST IR 8547) or eu (ECCG ACM 3.0)"}

var mcpTools = []mcpTool{
	{
		Name: "scan",
		Description: "Scan a local folder for cryptography that is quantum-vulnerable or weak today: source code, " +
			"dependency manifests and lock files, certificates and keys, server config files. Returns the grade (A+ to F), " +
			"the findings with file and line, and how to fix each. Reads .qshift.yml from the folder. Writes nothing.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"path":    strProp("folder to scan, absolute or relative to where qshift runs"),
			"profile": profileProp,
			"tests":   map[string]any{"type": "boolean", "description": "also show findings in test and example code (not graded)"},
			"staged":  map[string]any{"type": "boolean", "description": "only the files staged for the next git commit"},
		}, "required": []string{"path"}},
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		Name:        "explain",
		Description: "Explain a qshift rule id from a finding: what it means, how urgent it is, and how to fix it, with an example.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"rule": strProp("rule id, for example py-cryptography-rsa-keygen or tls-no-pq-kex"),
		}, "required": []string{"rule"}},
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		Name: "probe",
		Description: "Connect to live servers and check their TLS or SSH setup: post-quantum key exchange, certificate, " +
			"protocol versions. Targets: host[:port] (TLS, 443), ssh://host[:port], smtp://, imap://, pop3://host[:port].",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{
			"targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "servers to check"},
			"profile": profileProp,
		}, "required": []string{"targets"}},
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": true},
	},
}

// cmdMCP serves the Model Context Protocol over stdin and stdout, so an AI coding tool can run scan,
// explain and probe. Messages are JSON-RPC 2.0, one per line.
func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: qshift mcp (started by an MCP client, talks on stdin and stdout)")
		return exitError
	}
	in := bufio.NewScanner(stdin)
	in.Buffer(make([]byte, 64*1024), 8<<20)
	enc := json.NewEncoder(stdout)
	for in.Scan() {
		line := bytes.TrimSpace(in.Bytes())
		if len(line) == 0 {
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": mcpError{-32700, "parse error"}})
			continue
		}
		result, rpcErr := mcpHandle(req)
		//notifications get no answer
		if len(req.ID) == 0 {
			continue
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rpcErr != nil {
			resp["error"] = rpcErr
		} else {
			resp["result"] = result
		}
		if err := enc.Encode(resp); err != nil {
			return exitError
		}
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
		if p.ProtocolVersion == "" {
			p.ProtocolVersion = "2025-06-18"
		}
		return map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "qshift", "version": version},
			"instructions": "qshift finds cryptography that a quantum computer will break (RSA, ECC, Diffie-Hellman) and " +
				"cryptography that is weak today. Use scan on a project folder, explain on a rule id from a finding, probe on a server.",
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
		args, err := mcpArgs(p.Name, p.Arguments)
		if err != nil {
			return nil, &mcpError{-32602, err.Error()}
		}
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut)
		text := strings.TrimSpace(out.String())
		if e := strings.TrimSpace(errOut.String()); e != "" {
			text = strings.TrimSpace(text + "\n\n" + e)
		}
		if len(text) > maxToolText {
			text = text[:maxToolText] + "\n... (cut; scan a smaller folder or run qshift in a terminal for the rest)"
		}
		return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": code == exitError}, nil
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil, nil
	}
	return nil, &mcpError{-32601, "method not found: " + req.Method}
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
			return nil, fmt.Errorf("path is required")
		}
		args := profile([]string{"scan", "--format", "text"})
		if a.Tests {
			args = append(args, "--tests")
		}
		if a.Staged {
			args = append(args, "--staged")
		}
		//"--" keeps a path that starts with "-" from being read as a flag
		return append(args, "--", a.Path), nil
	case "explain":
		if a.Rule == "" {
			return nil, fmt.Errorf("rule is required")
		}
		return []string{"explain", a.Rule}, nil
	case "probe":
		if len(a.Targets) == 0 {
			return nil, fmt.Errorf("targets is required")
		}
		for _, t := range a.Targets {
			if strings.HasPrefix(t, "-") {
				return nil, fmt.Errorf("bad target %q", t)
			}
		}
		return append(profile([]string{"probe", "--format", "text"}), a.Targets...), nil
	}
	return nil, fmt.Errorf("unknown tool %q", tool)
}
