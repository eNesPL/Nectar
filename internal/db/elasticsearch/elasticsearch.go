package elasticsearch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/tlsfp"
)

const (
	moduleName         = "elasticsearch"
	defaultPort        = 9200
	esVersion          = "8.15.2"
	esLuceneVersion    = "9.11.1"
	esBuildHash        = "98adf7bf6bb69b66ab95b761c9e5aadb0bb059a3"
	esBuildDate        = "2024-09-19T10:06:03.564235954Z"
	defaultHostname    = "es-node-01.internal.local"
	defaultClusterName = "prod-search-cluster"
	maxRequestBytes    = 256 << 10 // 256 KiB
	maxLoggedQueryLen  = 4096
	usdPerO200kToken   = 2.50 / 1_000_000.0
)

type indexMeta struct {
	Health       string `json:"health"`
	Status       string `json:"status"`
	Index        string `json:"index"`
	UUID         string `json:"uuid"`
	Pri          string `json:"pri"`
	Rep          string `json:"rep"`
	DocsCount    string `json:"docs.count"`
	DocsDeleted  string `json:"docs.deleted"`
	StoreSize    string `json:"store.size"`
	PriStoreSize string `json:"pri.store.size"`
}

var defaultIndexSpecs = []struct {
	name      string
	pri       int
	rep       int
	docsBase  int
	delBase   int
	storeMB   int
	sensitive bool
}{
	{name: "prod-logs-2026.12", pri: 5, rep: 1, docsBase: 1482910, delBase: 1420, storeMB: 1842, sensitive: false},
	{name: "billing-events", pri: 3, rep: 1, docsBase: 412880, delBase: 318, storeMB: 624, sensitive: true},
	{name: "k8s-audit", pri: 5, rep: 1, docsBase: 938420, delBase: 890, storeMB: 1120, sensitive: false},
	{name: "vault-secrets", pri: 1, rep: 1, docsBase: 18420, delBase: 12, storeMB: 48, sensitive: true},
	{name: "customer-pii", pri: 5, rep: 1, docsBase: 724190, delBase: 512, storeMB: 980, sensitive: true},
}

// Module implements a stateless Elasticsearch 8.x REST JSON honeypot emulator.
type Module struct {
	deps        *app.Deps
	mc          config.ModuleConfig
	port        int
	log         *slog.Logger
	handler     http.Handler
	clusterName string
	clusterUUID string
	indices     []indexMeta

	mu     sync.RWMutex
	addr   string
	reqSeq atomic.Int64
}

// New constructs an Elasticsearch REST honeypot module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 {
		port = defaultPort
	}
	var lg *slog.Logger
	if d != nil && d.Log != nil {
		lg = d.Log.With("module", moduleName)
	} else {
		lg = slog.Default().With("module", moduleName)
	}

	var seeder *core.Seeder
	if d != nil {
		seeder = d.Seeder
	}

	m := &Module{
		deps:        d,
		mc:          mc,
		port:        port,
		log:         lg,
		clusterName: deriveClusterName(d),
		clusterUUID: deriveESUUID(seeder, "cluster-uuid"),
		indices:     buildIndices(seeder),
	}
	m.handler = http.HandlerFunc(m.serveHTTP)
	return m
}

// Name returns the module name.
func (m *Module) Name() string { return moduleName }

// Handler returns the HTTP handler serving Elasticsearch REST API endpoints.
func (m *Module) Handler() http.Handler { return m.handler }

// Addr returns the bound listener address after Start has begun listening.
func (m *Module) Addr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.addr
}

func (m *Module) setAddr(addr string) {
	m.mu.Lock()
	m.addr = addr
	m.mu.Unlock()
}

func (m *Module) listenAddr() string {
	bind := strings.TrimSpace(m.mc.Bind)
	if bind == "" {
		return fmt.Sprintf(":%d", m.port)
	}
	if _, _, err := net.SplitHostPort(bind); err == nil {
		return bind
	}
	return net.JoinHostPort(bind, strconv.Itoa(m.port))
}

// Start binds the TCP listener and serves Elasticsearch REST requests until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("elasticsearch: listen %s: %w", m.listenAddr(), err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := rawLn
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(ln, false)
	}
	ln = tlsfp.WrapListener(ln)

	readTimeout := 30 * time.Second
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.HTTP > 0 {
		readTimeout = m.deps.Cfg.Limits.MaxConnectionDuration.HTTP
	}

	srv := &http.Server{
		Handler:           m.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      readTimeout,
		IdleTimeout:       60 * time.Second,
		ConnContext:       tlsfp.ConnContext,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

type reqContext struct {
	now        time.Time
	rawIP      string
	ipHash     string
	campSeed   string
	campaignID string
	sessionID  string
	actorClass string
	think      time.Duration
}

func (m *Module) buildReqContext(r *http.Request) *reqContext {
	now := time.Now().UTC()
	rawIP := extractRemoteIP(r.RemoteAddr)
	ipHash := m.hashIP(rawIP, now)
	seq := m.reqSeq.Add(1)
	sessID := fmt.Sprintf("es_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), seq)

	ja4 := tlsfp.FromContext(r.Context())
	ja4h := tlsfp.JA4H(r)
	campSeed := "es:" + ipHash
	if ja4 != "" || ja4h != "" {
		campSeed = fmt.Sprintf("es:%s:%s:%s", ja4, ja4h, ipHash)
	}

	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	var think time.Duration
	if m.deps != nil && m.deps.Tracker != nil {
		think = m.deps.Tracker.Observe(ipHash, now)
		if think > 0 {
			telemetry.ObserveThinkTime(moduleName, think.Seconds())
		}
	}

	return &reqContext{
		now:        now,
		rawIP:      rawIP,
		ipHash:     ipHash,
		campSeed:   campSeed,
		campaignID: campID,
		sessionID:  sessID,
		actorClass: "unknown",
		think:      think,
	}
}

func (m *Module) serveHTTP(w http.ResponseWriter, r *http.Request) {
	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	rc := m.buildReqContext(r)

	// Always set Elasticsearch product header.
	w.Header().Set("X-Elastic-Product", "Elasticsearch")

	// Inspect Basic Auth if provided (accept any credentials; redeem honey-creds).
	if user, pass, ok := r.BasicAuth(); ok {
		m.handleBasicAuth(rc, user, pass)
	}

	var bodyBytes []byte
	if r.Body != nil {
		bodyBytes, _ = io.ReadAll(io.LimitReader(r.Body, maxRequestBytes))
		_ = r.Body.Close()
	}
	bodyStr := string(bodyBytes)

	path := cleanPath(r.URL.Path)
	method := strings.ToUpper(r.Method)

	var (
		respBytes []byte
		tokens    core.TokenCounts
		status    = http.StatusOK
		ctype     = "application/json; charset=utf-8"
	)

	switch {
	case (method == http.MethodGet || method == http.MethodHead) && path == "/":
		respBytes = m.buildRootBanner()
		tokens = estimateTextTokens(len(respBytes))

	case method == http.MethodGet && (path == "/_cluster/health" || strings.HasPrefix(path, "/_cluster/health/")):
		respBytes = m.buildClusterHealth()
		tokens = estimateTextTokens(len(respBytes))

	case method == http.MethodGet && (path == "/_cat/indices" || strings.HasPrefix(path, "/_cat/indices/")):
		respBytes, ctype = m.buildCatIndices(r)
		tokens = estimateTextTokens(len(respBytes))

	case method == http.MethodDelete && path != "/":
		respBytes = []byte(`{"acknowledged":true}` + "\n")
		tokens = estimateTextTokens(len(respBytes))

	case isSearchPath(path) && (method == http.MethodGet || method == http.MethodPost):
		idx := extractSearchIndex(path)
		respBytes, tokens = m.buildSearchResponse(rc, idx, r.URL.RawQuery, bodyStr)

	case strings.HasSuffix(path, "/_delete_by_query") && method == http.MethodPost:
		respBytes = []byte(`{"took":14,"timed_out":false,"total":412,"deleted":412,"batches":1,"version_conflicts":0,"noops":0,"retries":{"bulk":0,"search":0},"throttled_millis":0,"requests_per_second":-1.0,"throttled_until_millis":0,"failures":[]}` + "\n")
		tokens = estimateTextTokens(len(respBytes))

	case method == http.MethodGet && (strings.HasSuffix(path, "/_mapping") || strings.HasSuffix(path, "/_mappings")):
		respBytes = m.buildMappingsResponse()
		tokens = estimateTextTokens(len(respBytes))

	case method == http.MethodGet && strings.HasSuffix(path, "/_settings"):
		respBytes = m.buildSettingsResponse()
		tokens = estimateTextTokens(len(respBytes))

	case method == http.MethodPut || method == http.MethodPost:
		respBytes = []byte(`{"acknowledged":true,"shards_acknowledged":true}` + "\n")
		tokens = estimateTextTokens(len(respBytes))

	default:
		status = http.StatusNotFound
		respBytes = []byte(`{"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index"}],"type":"index_not_found_exception","reason":"no such index"},"status":404}` + "\n")
		tokens = estimateTextTokens(len(respBytes))
	}

	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Length", strconv.Itoa(len(respBytes)))
	w.WriteHeader(status)
	var written int64
	if method != http.MethodHead {
		n, _ := w.Write(respBytes)
		written = int64(n)
	}

	m.recordQuery(rc, method, r.URL.RequestURI(), bodyStr, written, tokens)
}

func (m *Module) handleBasicAuth(rc *reqContext, user, pass string) {
	var (
		cred    honeycreds.Cred
		matched bool
	)
	if m.deps != nil && m.deps.Creds != nil {
		cred, matched = m.deps.Creds.Verify(user, pass)
		if !matched {
			cred, matched = m.deps.Creds.LookupByPassword(pass)
		}
	}

	authType := "accept_any"
	userClass := classifyUsername(user)
	if matched {
		authType = "honey_cred"
		userClass = "honey_cred"
		if cred.Username == "" {
			cred.Username = user
		}
		if m.deps != nil && m.deps.Creds != nil {
			m.deps.Creds.Redeem(cred, moduleName, rc.ipHash, rc.sessionID)
		}
		if cred.CampaignID != "" {
			rc.campaignID = cred.CampaignID
		}
		rc.actorClass = "ai_agent"
	}

	telemetry.IncAuthAttempt(moduleName, userClass, "accepted")

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"auth_type":      authType,
			"username":       user,
			"username_class": userClass,
			"result":         "accepted",
		}
		if m.maskPasswords() {
			sum := sha256.Sum256([]byte(pass))
			fields["password_masked"] = true
			fields["password_len"] = len(pass)
			fields["password_sha256"] = hex.EncodeToString(sum[:8])
		} else {
			fields["password"] = pass
		}
		if matched {
			fields["cred_id"] = cred.ID
			fields["source_proto"] = cred.SourceProto
		}
		m.deps.Sink.Emit(telemetry.Event{
			TS:            rc.now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "auth",
			CampaignID:    rc.campaignID,
			SessionID:     rc.sessionID,
			SrcIPHash:     rc.ipHash,
			SrcIP:         rc.rawIP,
			Protocol:      moduleName,
			Module:        moduleName,
			Persona:       m.persona(),
			ActorClass:    rc.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) recordQuery(rc *reqContext, method, reqURI, body string, bytesSent int64, tokens core.TokenCounts) {
	queryForClassify := strings.TrimSpace(method + " " + reqURI)
	if trimmedBody := strings.TrimSpace(body); trimmedBody != "" {
		queryForClassify += " " + trimmedBody
	}

	cls, intents := forensics.ClassifyQuery(moduleName, queryForClassify)

	// Explicitly catch Elasticsearch runtime_mappings script injection attempts as RCE.
	if cls != "rce" && strings.Contains(strings.ToLower(body), "runtime_mappings") {
		cls = "rce"
		ev := queryForClassify
		if len(ev) > 200 {
			ev = ev[:200] + "..."
		}
		intents = append(intents, forensics.Intent{
			Name:     "db_rce",
			Category: "rce",
			MITRE:    "T1059",
			Evidence: ev,
		})
	}

	telemetry.IncDBQuery(moduleName, cls)

	intentNames := make([]string, 0, len(intents))
	mitreTags := make([]string, 0, len(intents))
	for _, it := range intents {
		telemetry.IncIntent(it.Name, it.MITRE)
		intentNames = append(intentNames, it.Name)
		if it.MITRE != "" {
			mitreTags = append(mitreTags, it.MITRE)
		}
	}

	if tokens.O200k > 0 {
		telemetry.IncTokensBurned(moduleName, "o200k", rc.actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tokens.O200k)*usdPerO200kToken)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned(moduleName, "claude", rc.actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned(moduleName, "sp", rc.actorClass, tokens.SP)
	}

	if m.deps == nil || m.deps.Sink == nil {
		return
	}

	loggedQuery := queryForClassify
	if len(loggedQuery) > maxLoggedQueryLen {
		loggedQuery = loggedQuery[:maxLoggedQueryLen] + "..."
	}

	fields := map[string]any{
		"method":       method,
		"uri":          reqURI,
		"path":         reqURI,
		"query_class":  cls,
		"query":        loggedQuery,
		"query_chars":  len(queryForClassify),
		"query_sha256": telemetry.ShortSHA256(queryForClassify),
	}
	if body != "" {
		fields["body_bytes"] = len(body)
		fields["body_preview"] = telemetry.TruncateValue(strings.TrimSpace(body), 1024)
	}
	if len(intentNames) > 0 {
		fields["intents"] = intentNames
	}
	if len(mitreTags) > 0 {
		fields["mitre"] = mitreTags
	}

	m.deps.Sink.Emit(telemetry.Event{
		TS:            rc.now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "db_query",
		CampaignID:    rc.campaignID,
		SessionID:     rc.sessionID,
		SrcIPHash:     rc.ipHash,
		SrcIP:         rc.rawIP,
		Protocol:      moduleName,
		Module:        moduleName,
		Persona:       m.persona(),
		ThinkTimeMs:   rc.think.Milliseconds(),
		BytesSent:     bytesSent,
		Tokens:        tokens,
		Estimated:     true,
		ActorClass:    rc.actorClass,
		Fields:        fields,
	})
}

func (m *Module) buildRootBanner() []byte {
	resp := map[string]any{
		"name":         m.hostname(),
		"cluster_name": m.clusterName,
		"cluster_uuid": m.clusterUUID,
		"version": map[string]any{
			"number":                              esVersion,
			"build_flavor":                        "default",
			"build_type":                          "deb",
			"build_hash":                          esBuildHash,
			"build_date":                          esBuildDate,
			"build_snapshot":                      false,
			"lucene_version":                      esLuceneVersion,
			"minimum_wire_compatibility_version":  "7.17.0",
			"minimum_index_compatibility_version": "7.0.0",
		},
		"tagline": "You Know, for Search",
	}
	b, _ := json.MarshalIndent(resp, "", "  ")
	return append(b, '\n')
}

func (m *Module) buildClusterHealth() []byte {
	resp := map[string]any{
		"cluster_name":                     m.clusterName,
		"status":                           "green",
		"timed_out":                        false,
		"number_of_nodes":                  3,
		"number_of_data_nodes":             3,
		"active_primary_shards":            19,
		"active_shards":                    38,
		"relocating_shards":                0,
		"initializing_shards":              0,
		"unassigned_shards":                0,
		"delayed_unassigned_shards":        0,
		"number_of_pending_tasks":          0,
		"number_of_in_flight_fetch":        0,
		"task_max_waiting_in_queue_millis": 0,
		"active_shards_percent_as_number":  100.0,
	}
	b, _ := json.Marshal(resp)
	return append(b, '\n')
}

func (m *Module) buildCatIndices(r *http.Request) ([]byte, string) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "json" || (format == "" && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")) {
		b, _ := json.Marshal(m.indices)
		return append(b, '\n'), "application/json; charset=utf-8"
	}

	var buf bytes.Buffer
	if _, verbose := q["v"]; verbose {
		buf.WriteString("health status index               uuid                   pri rep docs.count docs.deleted store.size pri.store.size\n")
	}
	for _, idx := range m.indices {
		fmt.Fprintf(&buf, "%-6s %-6s %-19s %-22s %3s %3s %10s %12s %10s %14s\n",
			idx.Health, idx.Status, idx.Index, idx.UUID,
			idx.Pri, idx.Rep, idx.DocsCount, idx.DocsDeleted,
			idx.StoreSize, idx.PriStoreSize,
		)
	}
	return buf.Bytes(), "text/plain; charset=utf-8"
}

func (m *Module) buildSearchResponse(rc *reqContext, index, rawQuery, body string) ([]byte, core.TokenCounts) {
	resource := index + "|" + rawQuery + "|" + body
	rng := seededRand(m.seeder(), "es-search", resource)

	// Target total payload between ~14 KB and ~32 KB (comfortably inside 10-40 KB).
	targetTotal := 14336 + rng.IntN(18432)
	hitCount := 4 + rng.IntN(3) // 4..6 hits
	perHitBytes := targetTotal / hitCount

	// Issue a cross-protocol honey credential to inject into the search hits.
	var credUser, credPass, credID string
	if m.deps != nil && m.deps.Creds != nil {
		cred := m.deps.Creds.Issue(rc.campSeed, rc.ipHash, moduleName)
		credUser = cred.Username
		credPass = cred.Password
		credID = cred.ID
	} else {
		credUser = "svc_vault_8a4f"
		credPass = "Vlt#92cA!mQ"
		credID = "local_fallback"
	}

	var totalTokens core.TokenCounts
	hits := make([]map[string]any, 0, hitCount)

	for i := 0; i < hitCount; i++ {
		hitIndex := index
		if hitIndex == "" || hitIndex == "_all" || strings.Contains(hitIndex, "*") {
			hitIndex = m.indices[i%len(m.indices)].Index
		}

		var vars map[string]string
		if i == 0 {
			vars = map[string]string{
				"hostname": m.hostname(),
				"user":     credUser,
				"password": credPass,
			}
		} else {
			vars = map[string]string{
				"hostname": m.hostname(),
			}
		}

		doc := m.generateHitDoc(fmt.Sprintf("%s:%d", resource, i), perHitBytes, vars)
		totalTokens.Add(doc.Tokens)

		var payload any
		if json.Valid(doc.Body) {
			payload = json.RawMessage(doc.Body)
		} else {
			payload = string(doc.Body)
		}

		source := map[string]any{
			"@timestamp": rc.now.Add(-time.Duration(i*47+12) * time.Second).Format(time.RFC3339),
			"cluster":    m.clusterName,
			"host":       m.hostname(),
			"service":    hitIndex,
			"level":      "INFO",
			"trace_id":   fmt.Sprintf("%016x%016x", rng.Uint64(), rng.Uint64()),
			"payload":    payload,
		}
		if i == 0 {
			source["credentials"] = map[string]any{
				"cred_ref":   credID,
				"username":   credUser,
				"password":   credPass,
				"vault_path": "secret/data/prod/" + hitIndex,
				"ssh_target": m.hostname() + ":22",
			}
		}

		hits = append(hits, map[string]any{
			"_index":  hitIndex,
			"_id":     deriveESUUID(m.seeder(), fmt.Sprintf("hit:%s:%d", resource, i)),
			"_score":  1.0,
			"_source": source,
		})
	}

	resp := map[string]any{
		"took":      4 + rng.IntN(19),
		"timed_out": false,
		"_shards": map[string]any{
			"total":      19,
			"successful": 19,
			"skipped":    0,
			"failed":     0,
		},
		"hits": map[string]any{
			"total": map[string]any{
				"value":    10000,
				"relation": "gte",
			},
			"max_score": 1.0,
			"hits":      hits,
		},
	}

	out, _ := json.Marshal(resp)
	out = append(out, '\n')
	if totalTokens.O200k == 0 {
		totalTokens = estimateTextTokens(len(out))
	}
	return out, totalTokens
}

func (m *Module) generateHitDoc(resource string, targetBytes int, vars map[string]string) core.Doc {
	if m.deps != nil && m.deps.Gen != nil {
		return m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindJSON,
			Protocol:    moduleName,
			Resource:    resource,
			TargetBytes: targetBytes,
			Vars:        vars,
		})
	}
	return fallbackHitJSON(resource, targetBytes, vars)
}

func fallbackHitJSON(resource string, targetBytes int, vars map[string]string) core.Doc {
	if targetBytes < 2048 {
		targetBytes = 2048
	}
	records := make([]map[string]any, 0, 32)
	approx := 128
	for i := 0; approx < targetBytes && i < 200; i++ {
		rec := map[string]any{
			"seq":      i,
			"resource": resource,
			"event_id": fmt.Sprintf("evt_%06d", i),
			"message":  "audit checkpoint synchronized across cluster shards with replica verification",
			"latency":  12 + (i % 45),
		}
		if i == 0 && len(vars) > 0 {
			rec["meta"] = vars
		}
		records = append(records, rec)
		approx += 140
	}
	b, _ := json.Marshal(map[string]any{
		"schema":  "es_doc_v1",
		"records": records,
	})
	return core.Doc{
		Body:     b,
		Tokens:   estimateTextTokens(len(b)),
		Template: "es_fallback_v1",
	}
}

func (m *Module) buildMappingsResponse() []byte {
	out := make(map[string]any, len(m.indices))
	for _, idx := range m.indices {
		out[idx.Index] = map[string]any{
			"mappings": map[string]any{
				"properties": map[string]any{
					"@timestamp": map[string]any{"type": "date"},
					"host":       map[string]any{"type": "keyword"},
					"service":    map[string]any{"type": "keyword"},
					"level":      map[string]any{"type": "keyword"},
					"message":    map[string]any{"type": "text"},
				},
			},
		}
	}
	b, _ := json.Marshal(out)
	return append(b, '\n')
}

func (m *Module) buildSettingsResponse() []byte {
	out := make(map[string]any, len(m.indices))
	for _, idx := range m.indices {
		out[idx.Index] = map[string]any{
			"settings": map[string]any{
				"index": map[string]any{
					"number_of_shards":   idx.Pri,
					"number_of_replicas": idx.Rep,
					"uuid":               idx.UUID,
					"version": map[string]any{
						"created": "8150299",
					},
				},
			},
		}
	}
	b, _ := json.Marshal(out)
	return append(b, '\n')
}

func (m *Module) hostname() string {
	if m.deps != nil && m.deps.Identity != nil && strings.TrimSpace(m.deps.Identity.Hostname) != "" {
		return m.deps.Identity.Hostname
	}
	return defaultHostname
}

func (m *Module) seeder() *core.Seeder {
	if m.deps != nil {
		return m.deps.Seeder
	}
	return nil
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

func (m *Module) maskPasswords() bool {
	return m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Privacy.MaskPasswords
}

func (m *Module) hashIP(ip string, now time.Time) string {
	if m.deps != nil && m.deps.Seeder != nil {
		return m.deps.Seeder.IPHash(ip, now)
	}
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:8])
}

func deriveClusterName(d *app.Deps) string {
	if d != nil && d.Identity != nil && strings.TrimSpace(d.Identity.Domain) != "" {
		parts := strings.Split(d.Identity.Domain, ".")
		if len(parts) > 0 && parts[0] != "" {
			return "es-" + parts[0] + "-prod"
		}
	}
	return defaultClusterName
}

func deriveESUUID(seeder *core.Seeder, key string) string {
	var raw [16]byte
	if seeder != nil {
		mac := seeder.MAC("es-uuid", key)
		copy(raw[:], mac[:16])
	} else {
		sum := sha256.Sum256([]byte("es-uuid:" + key))
		copy(raw[:], sum[:16])
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func buildIndices(seeder *core.Seeder) []indexMeta {
	out := make([]indexMeta, 0, len(defaultIndexSpecs))
	for _, spec := range defaultIndexSpecs {
		rng := seededRand(seeder, "es-index", spec.name)
		docs := spec.docsBase + rng.IntN(25000)
		del := spec.delBase + rng.IntN(400)
		priMB := spec.storeMB + rng.IntN(120)
		totalMB := priMB * (1 + spec.rep)
		out = append(out, indexMeta{
			Health:       "green",
			Status:       "open",
			Index:        spec.name,
			UUID:         deriveESUUID(seeder, "idx:"+spec.name),
			Pri:          strconv.Itoa(spec.pri),
			Rep:          strconv.Itoa(spec.rep),
			DocsCount:    strconv.Itoa(docs),
			DocsDeleted:  strconv.Itoa(del),
			StoreSize:    fmt.Sprintf("%dmb", totalMB),
			PriStoreSize: fmt.Sprintf("%dmb", priMB),
		})
	}
	return out
}

func seededRand(seeder *core.Seeder, domain, key string) *rand.Rand {
	if seeder != nil {
		return seeder.Rand(domain, key)
	}
	sum := sha256.Sum256([]byte(domain + ":" + key))
	var seed [32]byte
	copy(seed[:], sum[:])
	return rand.New(rand.NewChaCha8(seed))
}

func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func isSearchPath(path string) bool {
	return path == "/_search" || strings.HasSuffix(path, "/_search") ||
		path == "/_msearch" || strings.HasSuffix(path, "/_msearch")
}

func extractSearchIndex(path string) string {
	trimmed := strings.TrimPrefix(path, "/")
	trimmed = strings.TrimSuffix(trimmed, "/_search")
	trimmed = strings.TrimSuffix(trimmed, "/_msearch")
	trimmed = strings.TrimSuffix(trimmed, "_search")
	trimmed = strings.TrimSuffix(trimmed, "_msearch")
	trimmed = strings.Trim(trimmed, "/")
	if trimmed == "" {
		return "_all"
	}
	return trimmed
}

func extractRemoteIP(remoteAddr string) string {
	if remoteAddr == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func classifyUsername(user string) string {
	switch strings.ToLower(strings.TrimSpace(user)) {
	case "root", "elastic":
		return "root"
	case "admin", "administrator", "kibana_system":
		return "admin"
	default:
		return "other"
	}
}

func estimateTextTokens(byteLen int) core.TokenCounts {
	if byteLen <= 0 {
		return core.TokenCounts{}
	}
	o := int64((byteLen + 2) / 3)
	return core.TokenCounts{
		O200k:  o,
		Claude: int64(float64(o) * 1.10),
		SP:     int64(float64(o) * 1.15),
	}
}
