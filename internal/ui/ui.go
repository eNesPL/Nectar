package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	defaultBind     = "127.0.0.1:9090"
	defaultLimit    = 50
	maxListLimit    = 500
	defaultLast     = 24 * time.Hour
	tokenByteLength = 16 // 32 hex chars
	cspHeader       = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)

//go:embed static/*
var embeddedStatic embed.FS

// Module serves the embedded Nano Web UI, JSON API, /healthz, and Prometheus /metrics.
type Module struct {
	deps      *app.Deps
	bind      string
	token     string
	tokenPath string
	handler   http.Handler
	log       *slog.Logger
}

// New creates the Nano Web UI module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	var cfg *config.Config
	var log *slog.Logger
	if d != nil {
		cfg = d.Cfg
		log = d.Log
	}
	if log == nil {
		log = slog.Default()
	}

	bind := strings.TrimSpace(mc.Bind)
	if bind == "" && cfg != nil {
		bind = strings.TrimSpace(cfg.UI.Bind)
	}
	if bind == "" {
		bind = defaultBind
	}

	token, tokenPath := resolveToken(cfg, log)

	m := &Module{
		deps:      d,
		bind:      bind,
		token:     token,
		tokenPath: tokenPath,
		log:       log,
	}
	m.handler = m.buildHandler()
	return m
}

// Name returns the module name.
func (m *Module) Name() string {
	return "ui"
}

// Handler returns the HTTP handler for the UI, API, /healthz, and /metrics endpoints.
func (m *Module) Handler() http.Handler {
	return m.handler
}

// Token returns the active bearer/basic authentication token.
func (m *Module) Token() string {
	return m.token
}

// Start binds the configured listener and serves until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", m.bind)
	if err != nil {
		return fmt.Errorf("ui listen %s: %w", m.bind, err)
	}
	m.log.Info("nano web ui listening", "bind", ln.Addr().String(), "auth_token_file", m.tokenPath)

	srv := &http.Server{
		Handler:           m.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func resolveToken(cfg *config.Config, log *slog.Logger) (string, string) {
	if cfg != nil {
		if configured := strings.TrimSpace(cfg.UI.AuthTokenFile); configured != "" {
			data, err := os.ReadFile(configured)
			if err == nil {
				if tok := strings.TrimSpace(string(data)); tok != "" {
					return tok, configured
				}
				log.Warn("ui auth_token_file is empty; falling back to generated token", "path", configured)
			} else if !errors.Is(err, os.ErrNotExist) {
				log.Warn("failed to read ui auth_token_file; falling back to generated token", "path", configured, "err", err)
			}
		}

		if dataDir := strings.TrimSpace(cfg.DataDir); dataDir != "" {
			fallback := filepath.Join(dataDir, "ui_token")
			data, err := os.ReadFile(fallback)
			if err == nil {
				if tok := strings.TrimSpace(string(data)); tok != "" {
					log.Warn("using auto-generated ui auth token", "path", fallback)
					return tok, fallback
				}
			}
			if errors.Is(err, os.ErrNotExist) || err == nil {
				tok, genErr := generateHexToken(tokenByteLength)
				if genErr != nil {
					log.Error("failed to generate ui token", "err", genErr)
					return "", ""
				}
				if mkErr := os.MkdirAll(dataDir, 0o700); mkErr != nil {
					log.Warn("failed to create data_dir for ui token; using ephemeral in-memory token", "path", fallback, "err", mkErr)
					return tok, ""
				}
				if writeErr := writeTokenFile(fallback, tok); writeErr != nil {
					log.Warn("failed to persist ui token; using ephemeral in-memory token", "path", fallback, "err", writeErr)
					return tok, ""
				}
				log.Warn("generated new ui auth token", "path", fallback)
				return tok, fallback
			}
			log.Warn("failed to read fallback ui token; using ephemeral in-memory token", "path", fallback, "err", err)
		}
	}

	tok, err := generateHexToken(tokenByteLength)
	if err != nil {
		log.Error("failed to generate ephemeral ui token", "err", err)
		return "", ""
	}
	log.Warn("using ephemeral in-memory ui auth token (no data_dir configured)")
	return tok, ""
}

func generateHexToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeTokenFile(path, token string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(token + "\n")
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	_ = os.Chmod(path, 0o400)
	return nil
}

func (m *Module) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Public operational endpoints (no authentication).
	mux.HandleFunc("GET /healthz", m.handleHealthz)
	mux.Handle("GET /metrics", telemetry.MetricsHandler())

	// Protected JSON & replay API endpoints.
	mux.HandleFunc("GET /api/campaigns", m.requireAuth(m.handleCampaigns))
	mux.HandleFunc("GET /api/events", m.requireAuth(m.handleEvents))
	mux.HandleFunc("GET /api/prompts", m.requireAuth(m.handlePrompts))
	mux.HandleFunc("GET /api/auth", m.requireAuth(m.handleAuthAttempts))
	mux.HandleFunc("GET /api/uploads", m.requireAuth(m.handleUploads))
	mux.HandleFunc("GET /api/sessions", m.requireAuth(m.handleSessions))
	mux.HandleFunc("GET /api/sessions/{id}", m.requireAuth(m.handleSessionDetail))
	mux.HandleFunc("GET /api/sessions/{id}/replay", m.requireAuth(m.handleSessionReplay))
	mux.HandleFunc("GET /api/report", m.requireAuth(m.handleReport))
	mux.HandleFunc("/api/", m.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not found")
	}))

	// Embedded static Nano Web UI.
	staticSub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		panic(fmt.Sprintf("ui: static fs: %v", err))
	}
	mux.HandleFunc("/", m.handleStatic(staticSub))

	return mux
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", cspHeader)
}

func (m *Module) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		w.Header().Set("Cache-Control", "no-store")
		if !m.authorized(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Nectar UI", Bearer realm="Nectar UI"`)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (m *Module) authorized(r *http.Request) bool {
	if m.token == "" {
		return false
	}
	want := []byte(m.token)

	auth := r.Header.Get("Authorization")
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		got := []byte(strings.TrimSpace(auth[7:]))
		if subtle.ConstantTimeCompare(got, want) == 1 {
			return true
		}
	}

	if _, pass, ok := r.BasicAuth(); ok {
		got := []byte(pass)
		if subtle.ConstantTimeCompare(got, want) == 1 {
			return true
		}
	}

	return false
}

func (m *Module) store() *telemetry.Store {
	if m.deps == nil {
		return nil
	}
	return m.deps.Store
}

func (m *Module) maskPasswords() bool {
	return m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Privacy.MaskPasswords
}

func formatPassword(pw string, mask bool) string {
	if !mask || pw == "" {
		return pw
	}
	return fmt.Sprintf("[masked:len=%d]", len(pw))
}

func (m *Module) handleHealthz(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	w.Header().Set("Cache-Control", "no-store")
	var dbSize int64
	if s := m.store(); s != nil {
		dbSize = s.DBSizeBytes()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"db_size_bytes": dbSize,
	})
}


func (m *Module) handleEvents(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}

	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), defaultLimit, maxListLimit)
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = n
	}
	var since time.Time
	if raw := strings.TrimSpace(q.Get("last")); raw != "" {
		dur, err := parseDuration(raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid last duration: %v", err))
			return
		}
		since = time.Now().UTC().Add(-dur)
	}
	events, total, err := s.ListEventsFiltered(
		strings.TrimSpace(q.Get("campaign_id")),
		strings.TrimSpace(q.Get("protocol")),
		strings.TrimSpace(q.Get("type")),
		strings.TrimSpace(q.Get("q")),
		since, limit, offset,
	)
	if err != nil {
		m.log.Error("ui list events failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load event history")
		return
	}
	if m.maskPasswords() {
		for i := range events {
			events[i].Fields = maskEventFields(events[i].Fields)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"total": total,
		"limit": limit,
		"offset": offset,
	})
}

func (m *Module) handlePrompts(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 100, maxListLimit)
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = n
	}
	var since time.Time
	if raw := strings.TrimSpace(q.Get("last")); raw != "" {
		dur, err := parseDuration(raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid last duration: %v", err))
			return
		}
		since = time.Now().UTC().Add(-dur)
	}
	prompts, total, err := s.ListPrompts(
		strings.TrimSpace(q.Get("campaign_id")),
		strings.TrimSpace(q.Get("q")),
		since, limit, offset,
	)
	if err != nil {
		m.log.Error("ui list prompts failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load prompts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"prompts": prompts,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	})
}

func (m *Module) handleAuthAttempts(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 100, maxListLimit)
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = n
	}
	var since time.Time
	if raw := strings.TrimSpace(q.Get("last")); raw != "" {
		dur, err := parseDuration(raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid last duration: %v", err))
			return
		}
		since = time.Now().UTC().Add(-dur)
	}
	attempts, total, err := s.ListAuthAttempts(
		strings.TrimSpace(q.Get("campaign_id")),
		strings.TrimSpace(q.Get("protocol")),
		strings.TrimSpace(q.Get("q")),
		since, limit, offset,
	)
	if err != nil {
		m.log.Error("ui list auth attempts failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load auth attempts")
		return
	}
	if m.maskPasswords() {
		for i := range attempts {
			attempts[i].Password = formatPassword(attempts[i].Password, true)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"attempts": attempts,
		"total":    total,
		"limit":    limit,
		"offset":   offset,
	})
}

func (m *Module) handleUploads(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"), 100, maxListLimit)
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = n
	}
	var since time.Time
	if raw := strings.TrimSpace(q.Get("last")); raw != "" {
		dur, err := parseDuration(raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid last duration: %v", err))
			return
		}
		since = time.Now().UTC().Add(-dur)
	}
	uploads, total, err := s.ListUploads(
		strings.TrimSpace(q.Get("campaign_id")),
		strings.TrimSpace(q.Get("q")),
		since, limit, offset,
	)
	if err != nil {
		m.log.Error("ui list uploads failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load uploads")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"uploads": uploads,
		"total":   total,
		"limit":   limit,
		"offset":  offset,
	})
}

func maskEventFields(fields map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for key, value := range fields {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "password") || strings.Contains(lower, "passwd") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || lower == "authorization" {
			if text, ok := value.(string); ok && text != "" {
				out[key] = fmt.Sprintf("[masked:len=%d]", len(text))
				continue
			}
		}
		if nested, ok := value.(map[string]any); ok {
			out[key] = maskEventFields(nested)
			continue
		}
		out[key] = value
	}
	return out
}

func (m *Module) handleCampaigns(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	limit := parseLimit(r.URL.Query().Get("limit"), defaultLimit, maxListLimit)
	campaigns, err := s.ListCampaigns(limit)
	if err != nil {
		m.log.Error("ui list campaigns failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load campaigns")
		return
	}
	if campaigns == nil {
		campaigns = []telemetry.Campaign{}
	}
	writeJSON(w, http.StatusOK, campaigns)
}

type sessionSummary struct {
	SessionID   string    `json:"session_id"`
	CampaignID  string    `json:"campaign_id"`
	Protocol    string    `json:"protocol"`
	Username    string    `json:"username"`
	Password    string    `json:"password"`
	AuthType    string    `json:"auth_type"`
	HoneyCredID string    `json:"honey_cred_id,omitempty"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	DurationMs  int64     `json:"duration_ms"`
	SummaryText string    `json:"summary_text,omitempty"`
	HasReplay   bool      `json:"has_replay"`
	IntentCount int       `json:"intent_count"`
	MITRETags   []string  `json:"mitre_tags"`
	CmdCount    int       `json:"command_count"`
}

type sessionDetail struct {
	SessionID        string                    `json:"session_id"`
	CampaignID       string                    `json:"campaign_id"`
	Protocol         string                    `json:"protocol"`
	Username         string                    `json:"username"`
	Password         string                    `json:"password"`
	AuthType         string                    `json:"auth_type"`
	HoneyCredID      string                    `json:"honey_cred_id,omitempty"`
	StartedAt        time.Time                 `json:"started_at"`
	EndedAt          time.Time                 `json:"ended_at"`
	DurationMs       int64                     `json:"duration_ms"`
	SummaryText      string                    `json:"summary_text"`
	ExecutiveSummary string                    `json:"executive_summary"`
	HasReplay        bool                      `json:"has_replay"`
	Intents          []forensics.Intent        `json:"intents"`
	MITRETags        []string                  `json:"mitre_tags"`
	IOCs             forensics.IOCs            `json:"iocs"`
	Commands         []forensics.CommandRecord `json:"commands"`
}

func (m *Module) handleSessions(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	limit := parseLimit(r.URL.Query().Get("limit"), defaultLimit, maxListLimit)
	sessions, err := s.ListSessions(limit)
	if err != nil {
		m.log.Error("ui list sessions failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load sessions")
		return
	}

	mask := m.maskPasswords()
	out := make([]sessionSummary, 0, len(sessions))
	for _, sess := range sessions {
		var intents []forensics.Intent
		_ = decodeJSONBytes(sess.IntentsJSON, &intents)
		var mitre []string
		_ = decodeJSONBytes(sess.MitreJSON, &mitre)
		if mitre == nil {
			mitre = []string{}
		}
		var cmds []forensics.CommandRecord
		_ = decodeJSONBytes(sess.CommandsJSON, &cmds)

		durMs := sessionDurationMs(sess.StartedAt, sess.EndedAt)
		out = append(out, sessionSummary{
			SessionID:   sess.SessionID,
			CampaignID:  sess.CampaignID,
			Protocol:    sess.Protocol,
			Username:    sess.Username,
			Password:    formatPassword(sess.Password, mask),
			AuthType:    sess.AuthType,
			HoneyCredID: sess.HoneyCredID,
			StartedAt:   sess.StartedAt,
			EndedAt:     sess.EndedAt,
			DurationMs:  durMs,
			SummaryText: sess.SummaryText,
			HasReplay:   len(sess.Cast) > 0,
			IntentCount: len(intents),
			MITRETags:   mitre,
			CmdCount:    len(cmds),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (m *Module) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing session id")
		return
	}

	sess, ok, err := s.GetSession(id)
	if err != nil {
		m.log.Error("ui get session failed", "session_id", id, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load session")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "session not found")
		return
	}

	var intents []forensics.Intent
	_ = decodeJSONBytes(sess.IntentsJSON, &intents)
	if intents == nil {
		intents = []forensics.Intent{}
	}
	var mitre []string
	_ = decodeJSONBytes(sess.MitreJSON, &mitre)
	if mitre == nil {
		mitre = []string{}
	}
	var iocs forensics.IOCs
	_ = decodeJSONBytes(sess.IOCsJSON, &iocs)
	var cmds []forensics.CommandRecord
	_ = decodeJSONBytes(sess.CommandsJSON, &cmds)
	if cmds == nil {
		cmds = []forensics.CommandRecord{}
	}

	mask := m.maskPasswords()
	pw := formatPassword(sess.Password, mask)
	summary := sess.SummaryText
	if summary == "" {
		rep := forensics.BuildReport(forensics.SessionInput{
			SessionID:  sess.SessionID,
			CampaignID: sess.CampaignID,
			Protocol:   sess.Protocol,
			Username:   sess.Username,
			Password:   pw,
			AuthType:   sess.AuthType,
			StartedAt:  sess.StartedAt,
			EndedAt:    sess.EndedAt,
			Commands:   cmds,
		})
		summary = rep.ExecutiveSummary
	}

	writeJSON(w, http.StatusOK, sessionDetail{
		SessionID:        sess.SessionID,
		CampaignID:       sess.CampaignID,
		Protocol:         sess.Protocol,
		Username:         sess.Username,
		Password:         pw,
		AuthType:         sess.AuthType,
		HoneyCredID:      sess.HoneyCredID,
		StartedAt:        sess.StartedAt,
		EndedAt:          sess.EndedAt,
		DurationMs:       sessionDurationMs(sess.StartedAt, sess.EndedAt),
		SummaryText:      summary,
		ExecutiveSummary: summary,
		HasReplay:        len(sess.Cast) > 0,
		Intents:          intents,
		MITRETags:        mitre,
		IOCs:             iocs,
		Commands:         cmds,
	})
}

func (m *Module) handleSessionReplay(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing session id")
		return
	}

	sess, ok, err := s.GetSession(id)
	if err != nil {
		m.log.Error("ui get session replay failed", "session_id", id, "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load replay")
		return
	}
	if !ok || len(sess.Cast) == 0 {
		writeJSONError(w, http.StatusNotFound, "replay not found")
		return
	}

	w.Header().Set("Content-Type", "application/x-asciicast; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(sess.Cast)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sess.Cast)
}

func (m *Module) handleReport(w http.ResponseWriter, r *http.Request) {
	s := m.store()
	if s == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry store unavailable")
		return
	}

	dur := defaultLast
	if raw := strings.TrimSpace(r.URL.Query().Get("last")); raw != "" {
		parsed, err := parseDuration(raw)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid last duration: %v", err))
			return
		}
		dur = parsed
	}

	rep, err := s.Report(time.Now().UTC().Add(-dur))
	if err != nil {
		m.log.Error("ui report failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to build report")
		return
	}
	if rep.ByProtocol == nil {
		rep.ByProtocol = map[string]int64{}
	}
	if rep.ByActorClass == nil {
		rep.ByActorClass = map[string]int64{}
	}
	if rep.TopCampaigns == nil {
		rep.TopCampaigns = []telemetry.Campaign{}
	}
	if rep.RecentSessions == nil {
		rep.RecentSessions = []telemetry.ShellSession{}
	} else if m.maskPasswords() {
		for i := range rep.RecentSessions {
			rep.RecentSessions[i].Password = formatPassword(rep.RecentSessions[i].Password, true)
		}
	}

	writeJSON(w, http.StatusOK, rep)
}

func (m *Module) handleStatic(staticSub fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		name := strings.TrimPrefix(clean, "/")
		if name == "" {
			name = "index.html"
		}
		if strings.Contains(name, "..") {
			http.NotFound(w, r)
			return
		}

		data, err := fs.ReadFile(staticSub, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		ext := strings.ToLower(path.Ext(name))
		switch ext {
		case ".html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
		case ".js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
		case ".css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
		default:
			if ct := mime.TypeByExtension(ext); ct != "" {
				w.Header().Set("Content-Type", ct)
			} else {
				w.Header().Set("Content-Type", "application/octet-stream")
			}
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func parseLimit(raw string, def, max int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func sessionDurationMs(start, end time.Time) int64 {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return 0
	}
	return end.Sub(start).Milliseconds()
}

func decodeJSONBytes(b []byte, out any) error {
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

// parseDuration parses standard Go durations plus a day suffix "d" (e.g., "7d", "30d", "1d12h").
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("duration is empty")
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return 0, fmt.Errorf("duration must be positive, got %q", s)
		}
		return d, nil
	}

	idx := strings.IndexByte(s, 'd')
	if idx <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	daysPart := s[:idx]
	rest := s[idx+1:]
	days, err := strconv.ParseFloat(daysPart, 64)
	if err != nil || days < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	total := time.Duration(days * float64(24*time.Hour))
	if rest != "" {
		tail, err := time.ParseDuration(rest)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", s, err)
		}
		total += tail
	}
	if total <= 0 {
		return 0, fmt.Errorf("duration must be positive, got %q", s)
	}
	return total, nil
}
