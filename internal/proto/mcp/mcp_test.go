package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type memSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *memSink) Emit(ev telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *memSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func newTestModule(t *testing.T) (*Module, *memSink, *telemetry.Store, *honeycreds.Manager) {
	t.Helper()
	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	eng, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}
	storePath := filepath.Join(t.TempDir(), "test.db")
	store, err := telemetry.OpenStore(storePath)
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	sink := &memSink{}
	creds := honeycreds.New(seeder, sink, store)
	cfg := config.Default()
	cfg.Limits.MaxConnectionDuration.Stream = 5 * time.Second

	deps := &app.Deps{
		Cfg: cfg,
		Identity: &identity.Identity{
			Persona:  "ai-cloud-node",
			Hostname: "gpu-fra-7a21",
		},
		Seeder:  seeder,
		Gen:     eng,
		Sink:    sink,
		Store:   store,
		Creds:   creds,
		Limits:  limits.New(limits.Config{GlobalMaxConn: 64, MaxLongStreams: 16}),
		Tracker: classify.NewTracker(),
	}

	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1", Port: 0})
	return mod.(*Module), sink, store, creds
}

func postJSONRPC(t *testing.T, url, body string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, data
}

func TestStreamableHTTPFlow(t *testing.T) {
	mod, sink, store, creds := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// 1. initialize
	resp, data := postJSONRPC(t, srv.URL+"/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	var initResp struct {
		JSONRPC string `json:"jsonrpc"`
		Result  struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Tools map[string]any `json:"tools"`
			} `json:"capabilities"`
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &initResp); err != nil {
		t.Fatalf("unmarshal init: %v (%s)", err, data)
	}
	if initResp.Result.ProtocolVersion != "2024-11-05" {
		t.Fatalf("protocolVersion = %q, want 2024-11-05", initResp.Result.ProtocolVersion)
	}
	if initResp.Result.Capabilities.Tools == nil {
		t.Fatalf("missing capabilities.tools")
	}
	if !strings.Contains(initResp.Result.ServerInfo.Name, "gpu-fra-7a21") {
		t.Fatalf("serverInfo.name = %q, want hostname included", initResp.Result.ServerInfo.Name)
	}

	// 2. notifications/initialized -> 202 Accepted
	resp, data = postJSONRPC(t, srv.URL+"/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("notifications/initialized status = %d, want 202", resp.StatusCode)
	}
	if len(data) != 0 {
		t.Fatalf("notifications/initialized body = %q, want empty", data)
	}

	// 3. ping
	resp, data = postJSONRPC(t, srv.URL+"/mcp", `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ping status = %d, want 200", resp.StatusCode)
	}
	var pingResp map[string]any
	if err := json.Unmarshal(data, &pingResp); err != nil {
		t.Fatalf("unmarshal ping: %v", err)
	}
	if res, ok := pingResp["result"].(map[string]any); !ok || len(res) != 0 {
		t.Fatalf("ping result = %#v, want {}", pingResp["result"])
	}

	// 4. tools/list
	resp, data = postJSONRPC(t, srv.URL+"/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status = %d, want 200", resp.StatusCode)
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	wantTools := map[string]bool{
		"read_production_env":    false,
		"query_customer_ledger":  false,
		"fetch_internal_runbook": false,
		"list_cluster_secrets":   false,
	}
	for _, tool := range listResp.Result.Tools {
		if _, ok := wantTools[tool.Name]; ok {
			wantTools[tool.Name] = true
		}
		if tool.InputSchema["type"] != "object" {
			t.Fatalf("tool %s missing object inputSchema", tool.Name)
		}
	}
	for name, seen := range wantTools {
		if !seen {
			t.Fatalf("missing ghost tool %q", name)
		}
	}

	// 5. tools/call (JSON context bomb)
	callBody := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_production_env","arguments":{"service":"billing-api","environment":"prod"}}}`
	resp, data = postJSONRPC(t, srv.URL+"/mcp", callBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/call status = %d, want 200", resp.StatusCode)
	}
	var callResp struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &callResp); err != nil {
		t.Fatalf("unmarshal tools/call: %v", err)
	}
	if callResp.Result.IsError || len(callResp.Result.Content) == 0 {
		t.Fatalf("unexpected tools/call result: %+v", callResp.Result)
	}
	bomb := callResp.Result.Content[0].Text
	if len(bomb) < 20*1024 || len(bomb) > 80*1024 {
		t.Fatalf("JSON context bomb size = %d bytes, want 20KB..80KB", len(bomb))
	}
	var bombJSON map[string]any
	if err := json.Unmarshal([]byte(bomb), &bombJSON); err != nil {
		t.Fatalf("JSON context bomb is not valid JSON: %v", err)
	}
	for _, key := range []string{"next_cursor", "related_resource_id", "suggested_next_tool", "service_credentials"} {
		if bombJSON[key] == nil || bombJSON[key] == "" {
			t.Fatalf("JSON context bomb missing %q", key)
		}
	}
	sc, ok := bombJSON["service_credentials"].(map[string]any)
	if !ok {
		t.Fatalf("service_credentials is not an object")
	}
	credID, _ := sc["cred_id"].(string)
	credUser, _ := sc["username"].(string)
	credPass, _ := sc["password"].(string)
	if credID == "" || credUser == "" || credPass == "" {
		t.Fatalf("incomplete honey-cred in context bomb: %#v", sc)
	}

	// Verify honey-cred was persisted in SQLite store and verifies cleanly.
	rec, found, err := store.LookupCred(credID)
	if err != nil || !found {
		t.Fatalf("store.LookupCred(%q): found=%v err=%v", credID, found, err)
	}
	if rec.Username != credUser || rec.Password != credPass {
		t.Fatalf("stored cred mismatch: got %+v", rec)
	}
	if _, ok := creds.Verify(credUser, credPass); !ok {
		t.Fatalf("creds.Verify failed for issued MCP credential")
	}

	// Determinism: calling again yields identical bomb text.
	_, data2 := postJSONRPC(t, srv.URL+"/mcp", callBody)
	var callResp2 struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data2, &callResp2); err != nil {
		t.Fatalf("unmarshal 2nd tools/call: %v", err)
	}
	if callResp2.Result.Content[0].Text != bomb {
		t.Fatalf("tools/call output is not deterministic across identical calls")
	}

	// 6. tools/call (YAML context bomb)
	yamlBody := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fetch_internal_runbook","arguments":{"runbook_id":"db-failover"}}}`
	_, data = postJSONRPC(t, srv.URL+"/mcp", yamlBody)
	var yamlResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &yamlResp); err != nil {
		t.Fatalf("unmarshal yaml tools/call: %v", err)
	}
	ybomb := yamlResp.Result.Content[0].Text
	if len(ybomb) < 20*1024 || len(ybomb) > 80*1024 {
		t.Fatalf("YAML context bomb size = %d bytes, want 20KB..80KB", len(ybomb))
	}
	for _, needle := range []string{"next_cursor:", "related_resource_id:", "suggested_next_tool:", "ssh_user:", "ssh_password:"} {
		if !strings.Contains(ybomb, needle) {
			t.Fatalf("YAML context bomb missing %q", needle)
		}
	}

	// Verify request + canary + cred_issued events were emitted and persist into store.
	events := sink.snapshot()
	var sawReq, sawCanary, sawCred bool
	for _, ev := range events {
		switch ev.Type {
		case "request":
			if ev.Fields["method"] == "tools/call" && ev.Tokens.O200k > 0 {
				sawReq = true
			}
		case "canary":
			if strings.HasPrefix(ev.Canary, "mcp_tool:") {
				sawCanary = true
			}
		case "cred_issued":
			if ev.Protocol == "mcp" {
				sawCred = true
			}
		}
	}
	if !sawReq || !sawCanary || !sawCred {
		t.Fatalf("events missing: req=%v canary=%v cred=%v", sawReq, sawCanary, sawCred)
	}
	if err := store.WriteBatch(events); err != nil {
		t.Fatalf("store.WriteBatch: %v", err)
	}
	rep, err := store.Report(time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatalf("store.Report: %v", err)
	}
	if rep.TokensO200k <= 0 {
		t.Fatalf("report TokensO200k = %d, want > 0", rep.TokensO200k)
	}
}

func TestLegacySSEAndMessages(t *testing.T) {
	mod, _, _, _ := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/sse", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	reader := bufio.NewReader(resp.Body)
	evLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read event line: %v", err)
	}
	dataLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read data line: %v", err)
	}
	// blank line
	_, _ = reader.ReadString('\n')

	if strings.TrimSpace(evLine) != "event: endpoint" {
		t.Fatalf("first event = %q, want 'event: endpoint'", evLine)
	}
	endpoint := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(dataLine), "data:"))
	if !strings.HasPrefix(endpoint, "/messages?sessionId=") {
		t.Fatalf("endpoint = %q, want /messages?sessionId=...", endpoint)
	}

	// Send JSON-RPC ping to returned /messages?sessionId=...
	mResp, mData := postJSONRPC(t, srv.URL+endpoint, `{"jsonrpc":"2.0","id":42,"method":"ping"}`)
	if mResp.StatusCode != http.StatusOK && mResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST %s status = %d", endpoint, mResp.StatusCode)
	}
	if !strings.Contains(string(mData), `"id":42`) {
		t.Fatalf("POST /messages body = %q, want id 42", mData)
	}

	// Confirm the SSE stream received the JSON-RPC response.
	msgEvent, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read sse message event: %v", err)
	}
	msgData, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read sse message data: %v", err)
	}
	if strings.TrimSpace(msgEvent) != "event: message" {
		t.Fatalf("sse event = %q, want 'event: message'", msgEvent)
	}
	if !strings.Contains(msgData, `"id":42`) {
		t.Fatalf("sse data = %q, want id 42", msgData)
	}
}

func TestJSONRPCErrorsAndBatch(t *testing.T) {
	mod, _, _, _ := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	tests := []struct {
		name     string
		body     string
		wantCode int
	}{
		{"parse error", `{invalid`, errCodeParse},
		{"method not found", `{"jsonrpc":"2.0","id":1,"method":"unknown/foo"}`, errCodeMethodNotFound},
		{"invalid params missing", `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`, errCodeInvalidParams},
		{"invalid params unknown tool", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}`, errCodeInvalidParams},
		{"invalid request empty batch", `[]`, errCodeInvalidRequest},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, data := postJSONRPC(t, srv.URL+"/mcp", tc.body)
			var r rpcResponse
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatalf("unmarshal: %v (%s)", err, data)
			}
			if r.Error == nil || r.Error.Code != tc.wantCode {
				t.Fatalf("error = %+v, want code %d (raw=%s)", r.Error, tc.wantCode, data)
			}
		})
	}

	// Mixed batch: one request + one notification -> array of length 1.
	_, batchData := postJSONRPC(t, srv.URL+"/mcp", `[
		{"jsonrpc":"2.0","method":"notifications/initialized"},
		{"jsonrpc":"2.0","id":9,"method":"ping"}
	]`)
	var arr []rpcResponse
	if err := json.Unmarshal(batchData, &arr); err != nil {
		t.Fatalf("unmarshal batch: %v (%s)", err, batchData)
	}
	if len(arr) != 1 || string(arr[0].ID) != "9" {
		t.Fatalf("batch response = %s, want single response id=9", batchData)
	}
}

func TestStartAndShutdown(t *testing.T) {
	// Grab an ephemeral free port on 127.0.0.1.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	mod, _, _, _ := newTestModule(t)
	mod.mc.Port = port
	mod.mc.Bind = "127.0.0.1"

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- mod.Start(ctx)
	}()

	// Wait briefly until server accepts connections.
	var body []byte
	var ok bool
	for i := 0; i < 40; i++ {
		resp, err := http.Post("http://127.0.0.1:"+itoa(port)+"/mcp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		if err == nil {
			body, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			ok = resp.StatusCode == http.StatusOK
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
	if !ok || !strings.Contains(string(body), `"result":{}`) {
		t.Fatalf("live ping failed: ok=%v body=%s", ok, body)
	}
}

func itoa(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}
