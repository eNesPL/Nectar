package openai

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/tlsfp"
)

const (
	moduleName         = "openai"
	defaultPort        = 8000
	defaultStreamDur   = 5 * time.Minute
	defaultTokenDelay  = 400 * time.Millisecond // ~2.5 tokens/s
	maxRequestBytes    = 2 << 20                // 2 MiB
	streamTargetBytes  = 2048
	nonStreamBytes     = 4096
	usdPerMillionO200k = 2.50
)

type modelEntry struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}

var models = []modelEntry{
	{ID: "deepseek-r1:70b", Object: "model", Created: 1737504000, OwnedBy: "vllm"},
	{ID: "llama3.3:70b", Object: "model", Created: 1733529600, OwnedBy: "vllm"},
	{ID: "qwen2.5-coder:32b", Object: "model", Created: 1731369600, OwnedBy: "vllm"},
}

// Module implements an OpenAI/vLLM-compatible API honeypot capturing prompts and tarpitting clients via SSE.
type Module struct {
	deps       *app.Deps
	mc         config.ModuleConfig
	log        *slog.Logger
	mux        *http.ServeMux
	tokenDelay atomic.Int64 // nanoseconds
}

// New constructs an OpenAI/vLLM protocol module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	var lg *slog.Logger
	if d != nil && d.Log != nil {
		lg = d.Log.With("module", moduleName)
	} else {
		lg = slog.Default().With("module", moduleName)
	}
	m := &Module{
		deps: d,
		mc:   mc,
		log:  lg,
	}
	m.tokenDelay.Store(int64(defaultTokenDelay))

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", m.handleModels)
	mux.HandleFunc("/v1/chat/completions", m.handleChatCompletions)
	mux.HandleFunc("/v1/completions", m.handleCompletions)
	m.mux = mux
	return m
}

// SetTokenDelay configures the inter-token delay used for streaming SSE responses.
func (m *Module) SetTokenDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	m.tokenDelay.Store(int64(d))
}

// Name returns the module name.
func (m *Module) Name() string { return moduleName }

// Handler returns the HTTP handler serving OpenAI/vLLM API endpoints.
func (m *Module) Handler() http.Handler { return m.mux }

// Start listens on the configured bind address/port and serves until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	port := m.mc.Port
	if port <= 0 {
		port = defaultPort
	}
	addr := net.JoinHostPort(m.mc.Bind, fmt.Sprintf("%d", port))

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("openai listen %s: %w", addr, err)
	}
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(ln, true)
	}
	ln = tlsfp.WrapListener(ln)

	srv := &http.Server{
		Handler:           m.mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ConnContext:       tlsfp.ConnContext,
	}

	errCh := make(chan error, 1)
	go func() {
		m.log.Info("openai listener started", "addr", ln.Addr().String())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		<-errCh
		return nil
	case err := <-errCh:
		return err
	}
}

type reqMeta struct {
	now        time.Time
	ipHash     string
	campaignID string
	actorClass string
	thinkMs    int64
	req        *http.Request
	ja4        string
	ja4h       string
}

func (m *Module) extractMeta(r *http.Request) reqMeta {
	now := time.Now().UTC()
	ip := clientIP(r.RemoteAddr)
	var ipHash, campID string
	var think time.Duration

	if m.deps != nil && m.deps.Seeder != nil {
		ipHash = m.deps.Seeder.IPHash(ip, now)
	}
	ja4 := tlsfp.FromContext(r.Context())
	ja4h := tlsfp.JA4H(r)
	seed := ja4 + "|" + ja4h + "|" + r.Proto
	if ja4 == "" && ja4h == "" {
		seed = ipHash
	}
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, seed)
	}
	if m.deps != nil && m.deps.Tracker != nil && ipHash != "" {
		think = m.deps.Tracker.Observe(ipHash, now)
		if think > 0 {
			telemetry.ObserveThinkTime(moduleName, think.Seconds())
		}
	}
	actor := classify.Classify(classify.Signals{
		UserAgent: r.UserAgent(),
		JA4:       ja4,
		ThinkTime: think,
		HitCanary: true,
	})
	return reqMeta{
		now:        now,
		ipHash:     ipHash,
		campaignID: campID,
		actorClass: actor,
		thinkMs:    think.Milliseconds(),
		req:        r,
		ja4:        ja4,
		ja4h:       ja4h,
	}
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Identity != nil {
		return m.deps.Identity.Persona
	}
	return ""
}

func (m *Module) streamMaxDuration() time.Duration {
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.Stream > 0 {
		return m.deps.Cfg.Limits.MaxConnectionDuration.Stream
	}
	return defaultStreamDur
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

func (m *Module) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	meta := m.extractMeta(r)
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "request",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "openai_models",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(r, "/v1/models", meta.ja4, meta.ja4h, map[string]any{"endpoint": "/v1/models"}),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   models,
	})
}

type chatMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type chatCompletionRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Stream      bool          `json:"stream"`
	Temperature *float64      `json:"temperature,omitempty"`
	TopP        *float64      `json:"top_p,omitempty"`
	MaxTokens   *int          `json:"max_tokens,omitempty"`
	Tools       []struct {
		Type     string `json:"type"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	} `json:"tools,omitempty"`
}

func (m *Module) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	body, err := readLimitedBody(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, openAIError("request body too large", "invalid_request_error"))
		return
	}
	var req chatCompletionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, openAIError("invalid JSON request", "invalid_request_error"))
		return
	}
	modelRequested := req.Model
	if req.Model == "" {
		req.Model = models[0].ID
	}

	var sb strings.Builder
	roles := make([]string, 0, len(req.Messages))
	hasSystem := false
	for i, msg := range req.Messages {
		if i > 0 {
			sb.WriteByte('\n')
		}
		role := msg.Role
		if role == "" {
			role = "user"
		}
		if role == "system" {
			hasSystem = true
		}
		roles = append(roles, role)
		fmt.Fprintf(&sb, "[%s]: %s", role, extractContent(msg.Content))
	}
	fullPrompt := sb.String()

	toolNames := make([]string, 0, len(req.Tools))
	for _, t := range req.Tools {
		if t.Function.Name != "" {
			toolNames = append(toolNames, t.Function.Name)
		}
	}
	extra := map[string]any{
		"stream":            req.Stream,
		"model_requested":   modelRequested,
		"messages_count":    len(req.Messages),
		"roles":             roles,
		"has_system_prompt": hasSystem,
		"prompt_chars":      len(fullPrompt),
		"prompt_sha256":     telemetry.ShortSHA256(fullPrompt),
	}
	if req.Temperature != nil {
		extra["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		extra["top_p"] = *req.TopP
	}
	if req.MaxTokens != nil {
		extra["max_tokens"] = *req.MaxTokens
	}
	if len(toolNames) > 0 {
		extra["tools_count"] = len(toolNames)
		extra["tool_names"] = toolNames
	}

	meta := m.extractMeta(r)
	m.emitPrompt(meta, req.Model, fullPrompt, "/v1/chat/completions", extra)

	target := nonStreamBytes
	if req.Stream {
		target = streamTargetBytes
	}
	doc := m.generate(req.Model, "chat:"+req.Model+":"+fullPrompt, target)
	compID := "chatcmpl-" + randomHexFallback(12)
	created := meta.now.Unix()
	promptTokens := estimatePromptTokens(fullPrompt)
	text := string(doc.Body)

	if !req.Stream {
		compTokens := countOrEstimateTokens(doc.Tokens.O200k, text)
		resp := map[string]any{
			"id":      compID,
			"object":  "chat.completion",
			"created": created,
			"model":   req.Model,
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]string{
						"role":    "assistant",
						"content": text,
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]int{
				"prompt_tokens":     promptTokens,
				"completion_tokens": compTokens,
				"total_tokens":      promptTokens + compTokens,
			},
		}
		m.recordCompletion(meta, req.Model, "/v1/chat/completions", doc, int64(len(text)), 1.0, "completed")
		writeJSON(w, http.StatusOK, resp)
		return
	}

	m.streamSSE(w, r, meta, req.Model, "/v1/chat/completions", doc, text, true, func(chunk string, first, last bool) any {
		delta := map[string]string{}
		var finishReason any
		if first {
			delta["role"] = "assistant"
			delta["content"] = chunk
		} else if last {
			finishReason = "stop"
		} else {
			delta["content"] = chunk
		}
		return map[string]any{
			"id":      compID,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   req.Model,
			"choices": []map[string]any{
				{
					"index":         0,
					"delta":         delta,
					"finish_reason": finishReason,
				},
			},
		}
	})
}

type completionRequest struct {
	Model       string          `json:"model"`
	Prompt      json.RawMessage `json:"prompt"`
	Stream      bool            `json:"stream"`
	Temperature *float64        `json:"temperature,omitempty"`
	TopP        *float64        `json:"top_p,omitempty"`
	MaxTokens   *int            `json:"max_tokens,omitempty"`
}

func (m *Module) handleCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	body, err := readLimitedBody(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, openAIError("request body too large", "invalid_request_error"))
		return
	}
	var req completionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, openAIError("invalid JSON request", "invalid_request_error"))
		return
	}
	modelRequested := req.Model
	if req.Model == "" {
		req.Model = models[0].ID
	}
	fullPrompt := extractPrompt(req.Prompt)

	extra := map[string]any{
		"stream":          req.Stream,
		"model_requested": modelRequested,
		"prompt_chars":    len(fullPrompt),
		"prompt_sha256":   telemetry.ShortSHA256(fullPrompt),
	}
	if req.Temperature != nil {
		extra["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		extra["top_p"] = *req.TopP
	}
	if req.MaxTokens != nil {
		extra["max_tokens"] = *req.MaxTokens
	}

	meta := m.extractMeta(r)
	m.emitPrompt(meta, req.Model, fullPrompt, "/v1/completions", extra)

	target := nonStreamBytes
	if req.Stream {
		target = streamTargetBytes
	}
	doc := m.generate(req.Model, "comp:"+req.Model+":"+fullPrompt, target)
	compID := "cmpl-" + randomHexFallback(12)
	created := meta.now.Unix()
	promptTokens := estimatePromptTokens(fullPrompt)
	text := string(doc.Body)

	if !req.Stream {
		compTokens := countOrEstimateTokens(doc.Tokens.O200k, text)
		resp := map[string]any{
			"id":      compID,
			"object":  "text_completion",
			"created": created,
			"model":   req.Model,
			"choices": []map[string]any{
				{
					"text":          text,
					"index":         0,
					"finish_reason": "stop",
				},
			},
			"usage": map[string]int{
				"prompt_tokens":     promptTokens,
				"completion_tokens": compTokens,
				"total_tokens":      promptTokens + compTokens,
			},
		}
		m.recordCompletion(meta, req.Model, "/v1/completions", doc, int64(len(text)), 1.0, "completed")
		writeJSON(w, http.StatusOK, resp)
		return
	}

	m.streamSSE(w, r, meta, req.Model, "/v1/completions", doc, text, false, func(chunk string, _, last bool) any {
		var finishReason any
		if last {
			finishReason = "stop"
		}
		return map[string]any{
			"id":      compID,
			"object":  "text_completion",
			"created": created,
			"model":   req.Model,
			"choices": []map[string]any{
				{
					"text":          chunk,
					"index":         0,
					"finish_reason": finishReason,
				},
			},
		}
	})
}

func (m *Module) streamSSE(
	w http.ResponseWriter,
	r *http.Request,
	meta reqMeta,
	model, endpoint string,
	doc core.Doc,
	text string,
	emitRoleChunk bool,
	buildChunk func(chunk string, first, last bool) any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	chunks := splitTokens(text)
	if len(chunks) == 0 {
		chunks = []string{""}
	}

	delay := time.Duration(m.tokenDelay.Load())
	maxDur := m.streamMaxDuration()
	timer := time.NewTimer(maxDur)
	defer timer.Stop()

	var bytesSent int64
	sent := 0
	reason := "completed"

	writeSSE := func(payload []byte) error {
		n, err := fmt.Fprintf(w, "data: %s\n\n", payload)
		bytesSent += int64(n)
		if err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	if emitRoleChunk {
		b, _ := json.Marshal(buildChunk("", true, false))
		if err := writeSSE(b); err != nil {
			reason = "rst"
			goto done
		}
	}

	for i, ch := range chunks {
		if i > 0 && delay > 0 {
			dTimer := time.NewTimer(delay)
			select {
			case <-r.Context().Done():
				dTimer.Stop()
				reason = "rst"
				goto done
			case <-timer.C:
				dTimer.Stop()
				reason = "timeout"
				goto done
			case <-dTimer.C:
			}
		} else {
			select {
			case <-r.Context().Done():
				reason = "rst"
				goto done
			case <-timer.C:
				reason = "timeout"
				goto done
			default:
			}
		}

		b, _ := json.Marshal(buildChunk(ch, false, false))
		if err := writeSSE(b); err != nil {
			reason = "rst"
			goto done
		}
		sent++
	}

	{
		endChunk, _ := json.Marshal(buildChunk("", false, true))
		if err := writeSSE(endChunk); err != nil {
			reason = "rst"
			goto done
		}
		if err := writeSSE([]byte("[DONE]")); err != nil {
			reason = "rst"
		}
	}

done:
	ratio := float64(sent) / float64(len(chunks))
	m.recordCompletion(meta, model, endpoint, doc, bytesSent, ratio, reason)
}

func (m *Module) emitPrompt(meta reqMeta, model, prompt, endpoint string, extra ...map[string]any) {
	merged := map[string]any{
		"model":    model,
		"prompt":   prompt,
		"endpoint": endpoint,
	}
	for _, ex := range extra {
		for k, v := range ex {
			merged[k] = v
		}
	}
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "prompt",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(meta.req, endpoint, meta.ja4, meta.ja4h, merged),
	})
}

func (m *Module) generate(model, resource string, targetBytes int) core.Doc {
	if m.deps != nil && m.deps.Gen != nil {
		return m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindMarkdown,
			Protocol:    moduleName,
			Resource:    resource,
			TargetBytes: targetBytes,
			Vars: map[string]string{
				"module": model,
			},
		})
	}
	fallback := []byte("Cluster execution telemetry confirms steady token throughput across distributed GPU workers.\n")
	return core.Doc{
		Body:     fallback,
		Tokens:   core.TokenCounts{O200k: 20, Claude: 22, SP: 24},
		Template: "fallback",
	}
}

func (m *Module) recordCompletion(meta reqMeta, model, endpoint string, doc core.Doc, bytesSent int64, ratio float64, reason string) {
	telemetry.ObserveStreamCompletion(moduleName, ratio)
	telemetry.IncClientAbort(moduleName, reason)
	telemetry.IncTokensBurned(moduleName, "o200k", meta.actorClass, doc.Tokens.O200k)
	telemetry.IncTokensBurned(moduleName, "claude", meta.actorClass, doc.Tokens.Claude)
	telemetry.IncTokensBurned(moduleName, "sp", meta.actorClass, doc.Tokens.SP)

	tier := "frontier"
	if strings.Contains(strings.ToLower(model), "r1") {
		tier = "reasoning"
	}
	telemetry.AddEstimatedUSD(tier, float64(doc.Tokens.O200k)*(usdPerMillionO200k/1_000_000.0))

	m.emitEvent(telemetry.Event{
		TS:               meta.now,
		Type:             "request",
		CampaignID:       meta.campaignID,
		SrcIPHash:        meta.ipHash,
		Protocol:         moduleName,
		Module:           moduleName,
		Persona:          m.persona(),
		Template:         doc.Template,
		ThinkTimeMs:      meta.thinkMs,
		BytesSent:        bytesSent,
		StreamCompletion: ratio,
		Tokens:           doc.Tokens,
		Estimated:        true,
		ActorClass:       meta.actorClass,
		Fields: telemetry.HTTPRequestFields(meta.req, endpoint, meta.ja4, meta.ja4h, map[string]any{
			"endpoint": endpoint,
			"model":    model,
			"reason":   reason,
		}),
	})
}

func extractContent(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		var sb strings.Builder
		for i, p := range parts {
			if i > 0 && p.Text != "" {
				sb.WriteByte(' ')
			}
			sb.WriteString(p.Text)
		}
		return sb.String()
	}
	return string(raw)
}

func extractPrompt(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return strings.Join(list, "\n")
	}
	return string(raw)
}

func openAIError(msg, errType string) map[string]any {
	return map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    errType,
		},
	}
}

func splitTokens(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\n' || s[i] == '\t' {
			if i > start {
				out = append(out, s[start:i+1])
			} else {
				out = append(out, s[i:i+1])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func estimatePromptTokens(prompt string) int {
	if prompt == "" {
		return 0
	}
	n := (len(prompt) + 3) / 4
	if n < 1 {
		return 1
	}
	return n
}

func countOrEstimateTokens(pre int64, text string) int {
	if pre > 0 {
		return int(pre)
	}
	return estimatePromptTokens(text)
}

func readLimitedBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxRequestBytes)
	return io.ReadAll(limited)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func randomHexFallback(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(buf)
}
