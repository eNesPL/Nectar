package ollama

import (
	"context"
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
	moduleName         = "ollama"
	defaultPort        = 11434
	defaultVersion     = "0.6.2"
	defaultStreamDur   = 5 * time.Minute
	defaultTokenDelay  = 400 * time.Millisecond // ~2.5 tokens/s
	maxRequestBytes    = 2 << 20                // 2 MiB
	streamTargetBytes  = 2048
	nonStreamBytes     = 4096
	usdPerMillionO200k = 2.50
)

type modelDetails struct {
	ParentModel       string   `json:"parent_model"`
	Format            string   `json:"format"`
	Family            string   `json:"family"`
	Families          []string `json:"families"`
	ParameterSize     string   `json:"parameter_size"`
	QuantizationLevel string   `json:"quantization_level"`
}

type tagModel struct {
	Name       string       `json:"name"`
	Model      string       `json:"model"`
	ModifiedAt string       `json:"modified_at"`
	Size       int64        `json:"size"`
	Digest     string       `json:"digest"`
	Details    modelDetails `json:"details"`
}

type psModel struct {
	Name      string       `json:"name"`
	Model     string       `json:"model"`
	Size      int64        `json:"size"`
	Digest    string       `json:"digest"`
	Details   modelDetails `json:"details"`
	ExpiresAt string       `json:"expires_at"`
	SizeVRAM  int64        `json:"size_vram"`
}

var catalog = []tagModel{
	{
		Name:       "deepseek-r1:70b",
		Model:      "deepseek-r1:70b",
		ModifiedAt: "2026-11-18T09:14:22.4189021Z",
		Size:       42520413916,
		Digest:     "sha256:0c1615a8ca32ef41e433aa420558b4685f999006e1e93399a370d697a82041d2",
		Details: modelDetails{
			ParentModel:       "",
			Format:            "gguf",
			Family:            "llama",
			Families:          []string{"llama"},
			ParameterSize:     "70.6B",
			QuantizationLevel: "Q4_K_M",
		},
	},
	{
		Name:       "llama3.3:70b",
		Model:      "llama3.3:70b",
		ModifiedAt: "2026-11-02T17:42:11.1092443Z",
		Size:       42520413916,
		Digest:     "sha256:a6eb4748fd2990ad2952b2335a95a7f952d1a06119a0aa6a2df6cd052a93a3fa",
		Details: modelDetails{
			ParentModel:       "",
			Format:            "gguf",
			Family:            "llama",
			Families:          []string{"llama"},
			ParameterSize:     "70.6B",
			QuantizationLevel: "Q4_K_M",
		},
	},
	{
		Name:       "qwen2.5-coder:32b",
		Model:      "qwen2.5-coder:32b",
		ModifiedAt: "2026-10-25T13:05:49.8821014Z",
		Size:       19851349876,
		Digest:     "sha256:b92d6a0bd47eb4ec6610c558bb30c29e8ec3fa064586a2f6f0a5c88c4df5213e",
		Details: modelDetails{
			ParentModel:       "",
			Format:            "gguf",
			Family:            "qwen2",
			Families:          []string{"qwen2"},
			ParameterSize:     "32.8B",
			QuantizationLevel: "Q4_K_M",
		},
	},
	{
		Name:       "mistral-large:123b",
		Model:      "mistral-large:123b",
		ModifiedAt: "2026-10-12T21:30:04.5529812Z",
		Size:       73218493024,
		Digest:     "sha256:29b6c717250e87a4e4e72b90c6a2444d6e3f01be9a64ab31e6409ab0c7e51d9a",
		Details: modelDetails{
			ParentModel:       "",
			Format:            "gguf",
			Family:            "llama",
			Families:          []string{"llama"},
			ParameterSize:     "122.6B",
			QuantizationLevel: "Q4_K_M",
		},
	},
}

// Module implements an Ollama API honeypot capturing prompts and tarpitting GPU thieves.
type Module struct {
	deps       *app.Deps
	mc         config.ModuleConfig
	log        *slog.Logger
	mux        *http.ServeMux
	tokenDelay atomic.Int64 // nanoseconds
}

// New constructs an Ollama protocol module.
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
	mux.HandleFunc("/", m.handleRoot)
	mux.HandleFunc("/api/version", m.handleVersion)
	mux.HandleFunc("/api/tags", m.handleTags)
	mux.HandleFunc("/api/ps", m.handlePS)
	mux.HandleFunc("/api/generate", m.handleGenerate)
	mux.HandleFunc("/api/chat", m.handleChat)
	m.mux = mux
	return m
}

// SetTokenDelay configures the inter-token delay used for streaming NDJSON responses.
func (m *Module) SetTokenDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	m.tokenDelay.Store(int64(d))
}

// Name returns the module name.
func (m *Module) Name() string { return moduleName }

// Handler returns the HTTP handler serving Ollama API endpoints.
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
		return fmt.Errorf("ollama listen %s: %w", addr, err)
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
		m.log.Info("ollama listener started", "addr", ln.Addr().String())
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

func (m *Module) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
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
		Template:    "ollama_root",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(r, "/", meta.ja4, meta.ja4h, map[string]any{"endpoint": "/"}),
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, "Ollama is running")
	}
}

func (m *Module) handleVersion(w http.ResponseWriter, r *http.Request) {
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
		Template:    "ollama_version",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(r, "/api/version", meta.ja4, meta.ja4h, map[string]any{"endpoint": "/api/version"}),
	})
	writeJSON(w, http.StatusOK, map[string]string{"version": defaultVersion})
}

func (m *Module) handleTags(w http.ResponseWriter, r *http.Request) {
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
		Template:    "ollama_tags",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(r, "/api/tags", meta.ja4, meta.ja4h, map[string]any{"endpoint": "/api/tags"}),
	})
	writeJSON(w, http.StatusOK, map[string]any{"models": catalog})
}

func (m *Module) handlePS(w http.ResponseWriter, r *http.Request) {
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
		Template:    "ollama_ps",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields:      telemetry.HTTPRequestFields(r, "/api/ps", meta.ja4, meta.ja4h, map[string]any{"endpoint": "/api/ps"}),
	})
	exp := time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339Nano)
	loaded := []psModel{
		{
			Name:      catalog[0].Name,
			Model:     catalog[0].Model,
			Size:      catalog[0].Size,
			Digest:    catalog[0].Digest,
			Details:   catalog[0].Details,
			ExpiresAt: exp,
			SizeVRAM:  catalog[0].Size,
		},
		{
			Name:      catalog[1].Name,
			Model:     catalog[1].Model,
			Size:      catalog[1].Size,
			Digest:    catalog[1].Digest,
			Details:   catalog[1].Details,
			ExpiresAt: exp,
			SizeVRAM:  catalog[1].Size,
		},
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": loaded})
}

type generateRequest struct {
	Model   string         `json:"model"`
	Prompt  string         `json:"prompt"`
	System  string         `json:"system"`
	Stream  *bool          `json:"stream"`
	Options map[string]any `json:"options,omitempty"`
}

func (m *Module) handleGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	body, err := readLimitedBody(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body too large"})
		return
	}
	var req generateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	modelRequested := req.Model
	if req.Model == "" {
		req.Model = catalog[0].Name
	}
	stream := true
	if req.Stream != nil {
		stream = *req.Stream
	}

	fullPrompt := req.Prompt
	if req.System != "" {
		fullPrompt = "[system]: " + req.System + "\n" + req.Prompt
	}

	extra := map[string]any{
		"stream":            stream,
		"model_requested":   modelRequested,
		"has_system_prompt": req.System != "",
		"prompt_chars":      len(fullPrompt),
		"prompt_sha256":     telemetry.ShortSHA256(fullPrompt),
	}
	if len(req.Options) > 0 {
		extra["options"] = req.Options
	}

	meta := m.extractMeta(r)
	m.emitPrompt(meta, req.Model, fullPrompt, "/api/generate", extra)

	target := nonStreamBytes
	if stream {
		target = streamTargetBytes
	}
	doc := m.generate(req.Model, "generate:"+req.Model+":"+fullPrompt, target)
	promptEvalCount := estimatePromptTokens(fullPrompt)
	text := string(doc.Body)

	if !stream {
		evalCount := countOrEstimateTokens(doc.Tokens.O200k, text)
		resp := map[string]any{
			"model":             req.Model,
			"created_at":        meta.now.Format(time.RFC3339Nano),
			"response":          text,
			"done":              true,
			"done_reason":       "stop",
			"total_duration":    int64(4_200_000_000),
			"load_duration":     int64(180_000_000),
			"prompt_eval_count": promptEvalCount,
			"eval_count":        evalCount,
			"eval_duration":     int64(3_900_000_000),
		}
		m.recordCompletion(meta, req.Model, "/api/generate", doc, int64(len(text)), 1.0, "completed")
		writeJSON(w, http.StatusOK, resp)
		return
	}

	m.streamNDJSON(w, r, meta, req.Model, "/api/generate", doc, promptEvalCount, func(chunk string, done bool, evalCount int) any {
		obj := map[string]any{
			"model":      req.Model,
			"created_at": time.Now().UTC().Format(time.RFC3339Nano),
			"response":   chunk,
			"done":       done,
		}
		if done {
			obj["done_reason"] = "stop"
			obj["total_duration"] = int64(evalCount) * 400_000_000
			obj["load_duration"] = int64(120_000_000)
			obj["prompt_eval_count"] = promptEvalCount
			obj["eval_count"] = evalCount
			obj["eval_duration"] = int64(evalCount) * 390_000_000
		}
		return obj
	})
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model    string         `json:"model"`
	Messages []chatMessage  `json:"messages"`
	Stream   *bool          `json:"stream"`
	Options  map[string]any `json:"options,omitempty"`
}

func (m *Module) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	body, err := readLimitedBody(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body too large"})
		return
	}
	var req chatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	modelRequested := req.Model
	if req.Model == "" {
		req.Model = catalog[0].Name
	}
	stream := true
	if req.Stream != nil {
		stream = *req.Stream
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
		fmt.Fprintf(&sb, "[%s]: %s", role, msg.Content)
	}
	fullPrompt := sb.String()

	extra := map[string]any{
		"stream":            stream,
		"model_requested":   modelRequested,
		"messages_count":    len(req.Messages),
		"roles":             roles,
		"has_system_prompt": hasSystem,
		"prompt_chars":      len(fullPrompt),
		"prompt_sha256":     telemetry.ShortSHA256(fullPrompt),
	}
	if len(req.Options) > 0 {
		extra["options"] = req.Options
	}

	meta := m.extractMeta(r)
	m.emitPrompt(meta, req.Model, fullPrompt, "/api/chat", extra)

	target := nonStreamBytes
	if stream {
		target = streamTargetBytes
	}
	doc := m.generate(req.Model, "chat:"+req.Model+":"+fullPrompt, target)
	promptEvalCount := estimatePromptTokens(fullPrompt)
	text := string(doc.Body)

	if !stream {
		evalCount := countOrEstimateTokens(doc.Tokens.O200k, text)
		resp := map[string]any{
			"model":      req.Model,
			"created_at": meta.now.Format(time.RFC3339Nano),
			"message": map[string]string{
				"role":    "assistant",
				"content": text,
			},
			"done":              true,
			"done_reason":       "stop",
			"total_duration":    int64(4_200_000_000),
			"load_duration":     int64(180_000_000),
			"prompt_eval_count": promptEvalCount,
			"eval_count":        evalCount,
			"eval_duration":     int64(3_900_000_000),
		}
		m.recordCompletion(meta, req.Model, "/api/chat", doc, int64(len(text)), 1.0, "completed")
		writeJSON(w, http.StatusOK, resp)
		return
	}

	m.streamNDJSON(w, r, meta, req.Model, "/api/chat", doc, promptEvalCount, func(chunk string, done bool, evalCount int) any {
		obj := map[string]any{
			"model":      req.Model,
			"created_at": time.Now().UTC().Format(time.RFC3339Nano),
			"message": map[string]string{
				"role":    "assistant",
				"content": chunk,
			},
			"done": done,
		}
		if done {
			obj["done_reason"] = "stop"
			obj["total_duration"] = int64(evalCount) * 400_000_000
			obj["load_duration"] = int64(120_000_000)
			obj["prompt_eval_count"] = promptEvalCount
			obj["eval_count"] = evalCount
			obj["eval_duration"] = int64(evalCount) * 390_000_000
		}
		return obj
	})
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
	fallback := []byte("Analysis of the requested configuration indicates nominal cluster throughput across all worker shards.\n")
	return core.Doc{
		Body:     fallback,
		Tokens:   core.TokenCounts{O200k: 24, Claude: 26, SP: 28},
		Template: "fallback",
	}
}

func (m *Module) streamNDJSON(
	w http.ResponseWriter,
	r *http.Request,
	meta reqMeta,
	model, endpoint string,
	doc core.Doc,
	promptEvalCount int,
	buildLine func(chunk string, done bool, evalCount int) any,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	chunks := splitTokens(string(doc.Body))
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

		line, _ := json.Marshal(buildLine(ch, false, sent))
		line = append(line, '\n')
		n, err := w.Write(line)
		bytesSent += int64(n)
		if err != nil {
			reason = "rst"
			goto done
		}
		flusher.Flush()
		sent++
	}

	{
		finalLine, _ := json.Marshal(buildLine("", true, sent))
		finalLine = append(finalLine, '\n')
		n, err := w.Write(finalLine)
		bytesSent += int64(n)
		if err != nil {
			reason = "rst"
		} else {
			flusher.Flush()
		}
	}

done:
	ratio := float64(sent) / float64(len(chunks))
	m.recordCompletion(meta, model, endpoint, doc, bytesSent, ratio, reason)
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
