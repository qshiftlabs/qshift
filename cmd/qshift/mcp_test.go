package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/qshiftlabs/qshift/internal/model"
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
	//tool calls answer in any order: sort by id, the parse error (no id) last
	sort.SliceStable(got, func(i, j int) bool {
		if got[i].ID == nil || got[j].ID == nil {
			return got[j].ID == nil && got[i].ID != nil
		}
		return *got[i].ID < *got[j].ID
	})
	//8 answers: the notification gets none, the parse error gets one
	if len(got) != 8 {
		t.Fatalf("%d answers:\n%s", len(got), out.String())
	}
	if got[0].Result.ProtocolVersion != "2025-06-18" {
		t.Errorf("initialize: %+v", got[0])
	}
	if len(got[1].Result.Tools) != 5 {
		t.Errorf("tools/list: %+v", got[1].Result.Tools)
	}
	if txt := got[2].Result.Content[0].Text; !strings.Contains(txt, "app.py:2") || !strings.Contains(txt, "NIST") || got[2].Result.IsError {
		t.Errorf("scan: %s", txt)
	}
	if txt := got[3].Result.Content[0].Text; !strings.Contains(txt, "py-cryptography-rsa-keygen") {
		t.Errorf("explain: %s", txt)
	}
	//a missing argument is a tool error the model can read, not a protocol error
	if r := got[4]; r.Error != nil || !r.Result.IsError || !strings.Contains(r.Result.Content[0].Text, "path is required") {
		t.Errorf("scan without path: %+v", r)
	}
	for i, want := range []int{-32602, -32601, -32700} {
		if e := got[5+i].Error; e == nil || e.Code != want {
			t.Errorf("answer %d: error %+v, want %d", 5+i, e, want)
		}
	}
}

// mcpRun sends the lines and returns one decoded answer per line it got
func mcpRun(t *testing.T, lines ...string) []map[string]any {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := cmdMCP(nil, strings.NewReader(strings.Join(lines, "\n")), &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var got []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var r map[string]any
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		got = append(got, r)
	}
	//tool calls answer in any order: sort by id, answers without an id last
	sort.SliceStable(got, func(i, j int) bool {
		a, aok := got[i]["id"].(float64)
		b, bok := got[j]["id"].(float64)
		if !aok || !bok {
			return aok && !bok
		}
		return a < b
	})
	return got
}

func TestMCPVersion(t *testing.T) {
	for asked, want := range map[string]string{"2024-11-05": "2024-11-05", "2025-06-18": "2025-06-18", "2025-11-25": "2025-11-25", "2099-01-01": mcpVersions[0], "": mcpVersions[0]} {
		got := mcpRun(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{}}}`)
		if v := got[0]["result"].(map[string]any)["protocolVersion"]; v != want {
			t.Errorf("asked %q: got %v, want %s", asked, v, want)
		}
	}
}

func TestMCPInvalid(t *testing.T) {
	got := mcpRun(t,
		`{"id":5}`,
		`{"jsonrpc":"1.0","id":6,"method":"ping"}`,
		`[1,2]`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scan","arguments":{"path":5}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"probe","arguments":{"targets":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u"]}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"explain","arguments":{"rule":"--help"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"ping"}`,
	)
	if len(got) != 7 {
		t.Fatalf("%d answers: %v", len(got), got)
	}
	code := func(r map[string]any) float64 {
		e, _ := r["error"].(map[string]any)
		c, _ := e["code"].(float64)
		return c
	}
	//sorted by id: 5, 6, 7, 8, 9, 10, then the parse error without an id
	if code(got[0]) != -32600 || got[0]["id"] != float64(5) || code(got[1]) != -32600 || code(got[6]) != -32700 {
		t.Errorf("invalid requests: %v %v %v", got[0], got[1], got[6])
	}
	for i, want := range []string{"bad arguments", "at most 20 targets", "rule is required"} {
		r, _ := got[2+i]["result"].(map[string]any)
		if r == nil || r["isError"] != true || !strings.Contains(fmt.Sprint(r["content"]), want) {
			t.Errorf("answer %d: %v, want a tool error with %q", 2+i, got[2+i], want)
		}
	}
	if r, _ := got[5]["result"].(map[string]any); r == nil || got[5]["id"] != float64(10) {
		t.Errorf("ping: %v", got[5])
	}
}

func TestMCPFileAndHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	writeFiles(t, home, map[string]string{
		"proj/app.py":   "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n",
		"proj/other.py": "import hashlib\nh = hashlib.md5(b'x')\n",
	})
	args, err := mcpArgs("scan", json.RawMessage(`{"path":"~/proj/app.py"}`))
	if err != nil || args[len(args)-1] != filepath.Join(home, "proj", "app.py") {
		t.Fatalf("~ not expanded: %v %v", args, err)
	}
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code == exitError {
		t.Fatalf("file scan failed: %s", errOut.String())
	}
	if txt := out.String(); !strings.Contains(txt, "app.py:2") || strings.Contains(txt, "other.py") {
		t.Errorf("file scan should list only app.py:\n%s", txt)
	}
}

func TestMCPCutKeepsRunes(t *testing.T) {
	text := strings.Repeat("é", maxToolText)
	cut := maxToolText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	if !utf8.ValidString(text[:cut]) {
		t.Error("cut splits a rune")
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

func TestMCPCancelAndPingDuringCall(t *testing.T) {
	release := make(chan struct{})
	toolRunner = func(args []string, stdout, stderr io.Writer) int {
		<-release
		io.WriteString(stdout, "done")
		return exitOK
	}
	defer func() { toolRunner = run }()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		code := cmdMCP(nil, inR, outW, io.Discard)
		outW.Close()
		done <- code
	}()
	lines := bufio.NewScanner(outR)
	write := func(s string) {
		if _, err := io.WriteString(inW, s+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"explain","arguments":{"rule":"a"}}}`)
	write(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"explain","arguments":{"rule":"b"}}}`)
	write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`)
	write(`{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	//the ping answers while both calls still wait
	if !lines.Scan() || !strings.Contains(lines.Text(), `"id":4`) {
		t.Fatalf("first answer should be the ping: %q", lines.Text())
	}
	close(release)
	inW.Close()
	var rest []string
	for lines.Scan() {
		rest = append(rest, lines.Text())
	}
	if code := <-done; code != exitOK {
		t.Errorf("exit %d", code)
	}
	if len(rest) != 1 || !strings.Contains(rest[0], `"id":3`) || !strings.Contains(rest[0], "done") {
		t.Errorf("want only the answer to call 3, got %q", rest)
	}
}

func TestDeadlines(t *testing.T) {
	var out, errb strings.Builder
	if code := run([]string{"deadlines", "--where", "NIST", "--all"}, &out, &errb); code != exitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "transition timelines") || strings.Contains(out.String(), "Netherlands") {
		t.Errorf("--where NIST:\n%s", out.String())
	}
	out.Reset()
	run([]string{"deadlines", "--kind", "vendor goal", "--all", "--format", "json"}, &out, &errb)
	var got struct {
		Checked string
		Items   []struct{ Kind string }
	}
	if err := json.Unmarshal([]byte(out.String()), &got); err != nil || got.Checked == "" || len(got.Items) == 0 {
		t.Fatalf("json: %v %s", err, out.String())
	}
	for _, it := range got.Items {
		if it.Kind != "vendor goal" {
			t.Errorf("kind %s", it.Kind)
		}
	}
	for d, want := range map[string]string{"2027": "2027-12-31", "2026-04": "2026-04-31", "2026-03-15": "2026-03-15"} {
		if got := periodEnd(d); got != want {
			t.Errorf("periodEnd(%s) = %s", d, got)
		}
	}
}

// conforms checks v against the parts of JSON Schema the tools use
func conforms(t *testing.T, where string, schema map[string]any, v any) {
	t.Helper()
	switch schema["type"] {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			t.Errorf("%s: want object, got %T", where, v)
			return
		}
		props, _ := schema["properties"].(map[string]any)
		if req, ok := schema["required"].([]string); ok {
			for _, k := range req {
				if _, ok := m[k]; !ok {
					t.Errorf("%s: %s missing", where, k)
				}
			}
		}
		for k, sub := range m {
			ps, ok := props[k].(map[string]any)
			if !ok {
				t.Errorf("%s: %s not in the schema", where, k)
				continue
			}
			conforms(t, where+"."+k, ps, sub)
		}
	case "array":
		a, ok := v.([]any)
		if !ok {
			t.Errorf("%s: want array, got %T", where, v)
			return
		}
		for i, sub := range a {
			conforms(t, fmt.Sprintf("%s[%d]", where, i), schema["items"].(map[string]any), sub)
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			t.Errorf("%s: want string, got %T", where, v)
			return
		}
		if enum, ok := schema["enum"].([]string); ok {
			found := false
			for _, e := range enum {
				found = found || e == s
			}
			if !found {
				t.Errorf("%s: %q not in %v", where, s, enum)
			}
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			t.Errorf("%s: want integer, got %v", where, v)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			t.Errorf("%s: want boolean, got %T", where, v)
		}
	}
}

func TestMCPStructured(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"app.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nimport hashlib\nk = rsa.generate_private_key(65537, 2048)\nh = hashlib.md5(b'x')\n",
		"pq.log": "1.2.3.4 [x] \"GET / HTTP/2.0\" 200 \"curl/8.14.1\" TLSv1.3 0x11ec 0x11ec:X25519\n1.2.3.5 [x] \"GET / HTTP/2.0\" 200 \"curl/7.88.1\" TLSv1.3 X25519 X25519:prime256v1\n"})
	call := func(id int, name string, args any) string {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		return string(b)
	}
	got := mcpRun(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "scan", map[string]any{"path": dir}),
		call(3, "explain", map[string]any{"rule": "tls-no-pq-kex"}),
		call(4, "deadlines", map[string]any{"where": "United States", "all": true}),
		call(5, "scan", map[string]any{"path": filepath.Join(dir, "missing")}),
		call(6, "logs", map[string]any{"paths": []string{filepath.Join(dir, "pq.log")}, "top": 5}),
		call(7, "logs", map[string]any{"paths": []string{"-"}}),
	)
	if len(got) != 7 {
		t.Fatalf("%d answers", len(got))
	}
	schemas := map[string]map[string]any{}
	for _, tool := range mcpTools {
		if tool.OutputSchema == nil {
			t.Errorf("%s has no outputSchema", tool.Name)
		}
		schemas[tool.Name] = tool.OutputSchema
	}
	//the listed schemas are plain JSON
	tools := got[0]["result"].(map[string]any)["tools"].([]any)
	for _, tl := range tools {
		if _, ok := tl.(map[string]any)["outputSchema"].(map[string]any); !ok {
			t.Errorf("tools/list without outputSchema: %v", tl)
		}
	}
	for i, name := range []string{"scan", "explain", "deadlines"} {
		res := got[1+i]["result"].(map[string]any)
		sc, ok := res["structuredContent"]
		if !ok || res["isError"] == true {
			t.Errorf("%s: no structuredContent: %v", name, res)
			continue
		}
		conforms(t, name, schemas[name], sc)
	}
	scan := got[1]["result"].(map[string]any)["structuredContent"].(map[string]any)
	counts := scan["counts"].(map[string]any)
	if scan["grade"] == "" || scan["findingsTotal"].(float64) < 2 || counts["critical"].(float64) < 1 || counts["high"].(float64) < 1 || scan["truncated"] != false {
		t.Errorf("scan: %v", scan)
	}
	first := scan["findings"].([]any)[0].(map[string]any)
	if !strings.HasSuffix(first["path"].(string), "app.py") || first["line"].(float64) < 3 {
		t.Errorf("finding: %v", first)
	}
	if sc := got[2]["result"].(map[string]any)["structuredContent"].(map[string]any); sc["rule"] != "tls-no-pq-kex" || !strings.Contains(sc["text"].(string), "X25519MLKEM768") {
		t.Errorf("explain: %v", sc)
	}
	if items := got[3]["result"].(map[string]any)["structuredContent"].(map[string]any)["items"].([]any); len(items) == 0 {
		t.Error("deadlines: no items")
	}
	logs := got[5]["result"].(map[string]any)
	if sc, ok := logs["structuredContent"].(map[string]any); !ok || sc["postQuantum"].(float64) != 1 || sc["withGroup"].(float64) != 2 {
		t.Errorf("logs: %v", logs)
	} else {
		conforms(t, "logs", schemas["logs"], sc)
	}
	if res := got[6]["result"].(map[string]any); res["isError"] != true {
		t.Errorf("logs from stdin must be refused: %v", res)
	}
	//a failed scan is a tool error, without a structured result
	if res := got[4]["result"].(map[string]any); res["isError"] != true || res["structuredContent"] != nil {
		t.Errorf("missing path: %v", res)
	}
}

func TestFindingsResultCaps(t *testing.T) {
	r := &model.ScanResult{Grade: "C"}
	for i := 0; i < maxToolFindings+5; i++ {
		r.Findings = append(r.Findings, model.Finding{RuleID: "x", Level: model.LevelCritical, Algorithm: "RSA"})
	}
	r.Findings = append(r.Findings, model.Finding{RuleID: "y", Level: model.LevelHigh, Suppressed: true})
	sc := findingsResult(r)
	if sc["findingsTotal"] != maxToolFindings+5 || sc["truncated"] != true || len(sc["findings"].([]map[string]any)) != maxToolFindings || sc["counts"].(map[string]int)["high"] != 0 {
		t.Errorf("caps: %v %v", sc["findingsTotal"], sc["counts"])
	}
}
