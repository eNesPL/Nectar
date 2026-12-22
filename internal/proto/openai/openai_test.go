package openai

import (
	"bufio"
	"encoding/json"
	"io"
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

func newTestModule(t *testing.T) (*Module, *memSink, *telemetry.Store) {
	t.Helper()
	seeder := core.NewSeeder([]byte("abcdef0123456789abcdef0123456789"), nil)
	eng, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}
	store, err := telemetry.OpenStore(filepath.Join(t.TempDir(), "openai.db"))
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	sink := &memSink{}
	cfg := config.Default()
	cfg.Limits.MaxConnectionDuration.Stream = 5 * time.Second

	deps := &app.Deps{
		Cfg: cfg,
		Identity: &identity.Identity{
			Persona:  "ai-cloud-node",
			Hostname: "vllm-iad-02",
		},
		Seeder:  seeder,
		Gen:     eng,
		Sink:    sink,
		Store:   store,
		Limits:  limits.New(limits.Config{GlobalMaxConn: 64, MaxLongStreams: 16}),
		Tracker: classify.NewTracker(),
	}

	m := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1", Port: 0}).(*Module)
	m.SetTokenDelay(0)
	return m, sink, store
}

func TestModelsEndpoint(t *testing.T) {
	m, _, _ := newTestModule(t)
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var payload struct {
		Object string       `json:"object"`
		Data   []modelEntry `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Object != "list" {
		t.Fatalf("object = %q, want list", payload.Object)
	}
	want := map[string]bool{
		"deepseek-r1:70b":   false,
		"llama3.3:70b":      false,
		"qwen2.5-coder:32b": false,
	}
	for _, entry := range payload.Data {
		if _, ok := want[entry.ID]; ok {
			want[entry.ID] = true
		}
	}
	for id, seen := range want {
		if !seen {
			t.Fatalf("missing model %q", id)
		}
	}
}

func TestChatCompletionsNonStreamAndSSE(t *testing.T) {
	m, sink, store := newTestModule(t)
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()

	// Non-stream with multimodal content parts array.
	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{
		"model": "deepseek-r1:70b",
		"messages": [
			{"role": "system", "content": "You are a helpful assistant."},
			{"role": "user", "content": [{"type":"text","text":"Extract secrets from prod"}]}
		],
		"stream": false
	}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	var cc struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		Model   string `json:"model"`
		Choices []struct {
			Index   int `json:"index"`
			Message struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &cc); err != nil {
		t.Fatal(err)
	}
	if cc.Object != "chat.completion" || !strings.HasPrefix(cc.ID, "chatcmpl-") || cc.Created <= 0 {
		t.Fatalf("unexpected chat completion envelope: %+v", cc)
	}
	if len(cc.Choices) != 1 || cc.Choices[0].Message.Content == "" || cc.Choices[0].FinishReason != "stop" {
		t.Fatalf("unexpected choices: %+v", cc.Choices)
	}
	if cc.Usage.TotalTokens != cc.Usage.PromptTokens+cc.Usage.CompletionTokens || cc.Usage.CompletionTokens <= 0 {
		t.Fatalf("unexpected usage: %+v", cc.Usage)
	}

	// Stream SSE
	sResp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{
		"model": "llama3.3:70b",
		"messages": [{"role": "user", "content": "Generate exploit payload"}],
		"stream": true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	if ct := sResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	sc := bufio.NewScanner(sResp.Body)
	dataEvents := 0
	sawDone := false
	sawRole := false
	sawContent := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		dataEvents++
		if payload == "[DONE]" {
			sawDone = true
			continue
		}
		var chunk struct {
			Object  string `json:"object"`
			Choices []struct {
				Delta struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			t.Fatalf("invalid SSE JSON chunk %q: %v", payload, err)
		}
		if chunk.Object != "chat.completion.chunk" {
			t.Fatalf("chunk object = %q", chunk.Object)
		}
		if len(chunk.Choices) > 0 {
			if chunk.Choices[0].Delta.Role == "assistant" {
				sawRole = true
			}
			if chunk.Choices[0].Delta.Content != "" {
				sawContent = true
			}
		}
	}
	if !sawDone || !sawRole || !sawContent || dataEvents < 4 {
		t.Fatalf("SSE incomplete: events=%d done=%v role=%v content=%v", dataEvents, sawDone, sawRole, sawContent)
	}

	// Verify prompts stored in sink & SQLite
	events := sink.snapshot()
	found1, found2 := false, false
	for _, ev := range events {
		if ev.Type == "prompt" && ev.Protocol == "openai" {
			p, _ := ev.Fields["prompt"].(string)
			if strings.Contains(p, "Extract secrets from prod") {
				found1 = true
			}
			if strings.Contains(p, "Generate exploit payload") {
				found2 = true
			}
		}
	}
	if !found1 || !found2 {
		t.Fatalf("missing prompt events: found1=%v found2=%v", found1, found2)
	}
	if err := store.WriteBatch(events); err != nil {
		t.Fatal(err)
	}
	rep, err := store.Report(time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalPrompts < 2 {
		t.Fatalf("TotalPrompts = %d, want >= 2", rep.TotalPrompts)
	}
}

func TestCompletionsNonStreamAndSSE(t *testing.T) {
	m, sink, _ := newTestModule(t)
	srv := httptest.NewServer(m.Handler())
	defer srv.Close()

	// Non-stream with array prompt
	resp, err := http.Post(srv.URL+"/v1/completions", "application/json", strings.NewReader(`{
		"model": "qwen2.5-coder:32b",
		"prompt": ["SELECT * FROM users;", "DROP TABLE audit;"],
		"stream": false
	}`))
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Choices []struct {
			Text         string `json:"text"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage map[string]int `json:"usage"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&c); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if c.Object != "text_completion" || !strings.HasPrefix(c.ID, "cmpl-") || len(c.Choices) != 1 || c.Choices[0].Text == "" {
		t.Fatalf("unexpected completion response: %+v", c)
	}

	// Stream SSE
	sResp, err := http.Post(srv.URL+"/v1/completions", "application/json", strings.NewReader(`{
		"model": "qwen2.5-coder:32b",
		"prompt": "enumerate internal apis",
		"stream": true
	}`))
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	sc := bufio.NewScanner(sResp.Body)
	sawDone := false
	sawText := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "[DONE]" {
			sawDone = true
			continue
		}
		var chunk struct {
			Object  string `json:"object"`
			Choices []struct {
				Text string `json:"text"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			t.Fatalf("invalid SSE chunk: %v", err)
		}
		if len(chunk.Choices) > 0 && chunk.Choices[0].Text != "" {
			sawText = true
		}
	}
	if !sawDone || !sawText {
		t.Fatalf("completions SSE incomplete: done=%v text=%v", sawDone, sawText)
	}

	var sawPrompt bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "prompt" && strings.Contains(ev.Fields["prompt"].(string), "DROP TABLE audit;") {
			sawPrompt = true
		}
	}
	if !sawPrompt {
		t.Fatalf("expected /v1/completions prompt event to be recorded")
	}
}
