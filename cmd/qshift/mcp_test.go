package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCP(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"app.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"})
	call := func(id int, name string, args any) string {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		return string(b)
	}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		call(3, "scan", map[string]any{"path": dir, "profile": "nist"}),
		call(4, "explain", map[string]any{"rule": "py-cryptography-rsa-keygen"}),
		call(5, "scan", map[string]any{}),
		call(6, "nope", map[string]any{}),
		`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`,
		`not json`,
	}, "\n")
	var out, errOut bytes.Buffer
	if code := cmdMCP(nil, strings.NewReader(in), &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	type resp struct {
		ID     *int `json:"id"`
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			Tools           []struct {
				Name string `json:"name"`
			} `json:"tools"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *mcpError `json:"error"`
	}
	var got []resp
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r resp
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		got = append(got, r)
	}
	//7 answers: the notification gets none, the parse error gets one
	if len(got) != 8 {
		t.Fatalf("%d answers:\n%s", len(got), out.String())
	}
	if got[0].Result.ProtocolVersion != "2025-06-18" {
		t.Errorf("initialize: %+v", got[0])
	}
	if len(got[1].Result.Tools) != 3 {
		t.Errorf("tools/list: %+v", got[1].Result.Tools)
	}
	if txt := got[2].Result.Content[0].Text; !strings.Contains(txt, "app.py:2") || !strings.Contains(txt, "NIST") || got[2].Result.IsError {
		t.Errorf("scan: %s", txt)
	}
	if txt := got[3].Result.Content[0].Text; !strings.Contains(txt, "py-cryptography-rsa-keygen") {
		t.Errorf("explain: %s", txt)
	}
	for i, want := range []int{-32602, -32602, -32601, -32700} {
		if e := got[4+i].Error; e == nil || e.Code != want {
			t.Errorf("answer %d: error %+v, want %d", 4+i, e, want)
		}
	}
}

func TestMCPArgs(t *testing.T) {
	args, err := mcpArgs("scan", json.RawMessage(`{"path":"--json=/tmp/x","staged":true}`))
	if err != nil || args[len(args)-2] != "--" || args[len(args)-1] != "--json=/tmp/x" {
		t.Errorf("path read as a flag: %v %v", args, err)
	}
	if _, err := mcpArgs("probe", json.RawMessage(`{"targets":["--json=/tmp/x"]}`)); err == nil {
		t.Error("probe target read as a flag")
	}
}
