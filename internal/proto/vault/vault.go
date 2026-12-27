package vault

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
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
	moduleName         = "vault"
	defaultPort        = 8200
	defaultHTTPTimeout = 30 * time.Second
	shutdownTimeout    = 5 * time.Second
	vaultVersion       = "1.17.6"
	clusterName        = "vault-prod-eu"
	clusterID          = "a4f2c8d1-7b3e-4e9a-9c12-8f4d2e6a1b09"
	usdPerMillionO200k = 2.50
)

var secretKeys = []string{
	"prod/db",
	"prod/ssh",
	"prod/aws",
	"prod/llm-api",
	"prod/redis",
}

// Module implements a HashiCorp Vault HTTP API honeypot (default port 8200).
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	log  *slog.Logger
	mux  *http.ServeMux

	addrMu sync.RWMutex
	addr   string
}

// New constructs a HashiCorp Vault protocol module.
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
	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handle)
	m.mux = mux
	return m
}

// Name returns the module identifier.
func (m *Module) Name() string { return moduleName }

// Handler returns the HTTP handler serving Vault API endpoints.
func (m *Module) Handler() http.Handler { return m.mux }

// Addr returns the bound listener address once Start has bound it.
func (m *Module) Addr() string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	return m.addr
}

func (m *Module) setAddr(addr string) {
	m.addrMu.Lock()
	m.addr = addr
	m.addrMu.Unlock()
}

func (m *Module) listenAddr() string {
	bind := strings.TrimSpace(m.mc.Bind)
	if _, _, err := net.SplitHostPort(bind); err == nil {
		return bind
	}
	port := m.mc.Port
	if port <= 0 {
		port = defaultPort
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

// Start listens on the configured HTTP address/port and serves until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	addr := m.listenAddr()
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("vault listen %s: %w", addr, err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := net.Listener(rawLn)
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(ln, false)
	}
	ln = tlsfp.WrapListener(ln)

	maxDur := m.httpMaxDuration()
	srv := &http.Server{
		Handler:           m.mux,
		ConnContext:       tlsfp.ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       maxDur,
		WriteTimeout:      maxDur,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		m.log.Info("vault listener started", "addr", rawLn.Addr().String())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		<-errCh
		return nil
	case err := <-errCh:
		return err
	}
}

func (m *Module) httpMaxDuration() time.Duration {
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.HTTP > 0 {
		return m.deps.Cfg.Limits.MaxConnectionDuration.HTTP
	}
	return defaultHTTPTimeout
}

func (m *Module) hostname() string {
	if m.deps != nil && m.deps.Identity != nil && m.deps.Identity.Hostname != "" {
		return m.deps.Identity.Hostname
	}
	return "vault-eu-01"
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Identity != nil {
		return m.deps.Identity.Persona
	}
	return ""
}

func (m *Module) maskPasswords() bool {
	return m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Privacy.MaskPasswords
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

type reqMeta struct {
	now          time.Time
	ipHash       string
	ja4          string
	campaignSeed string
	campaignID   string
	actorClass   string
	thinkMs      int64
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
		now:          now,
		ipHash:       ipHash,
		ja4:          ja4,
		campaignSeed: seed,
		campaignID:   campID,
		actorClass:   actor,
		thinkMs:      think.Milliseconds(),
	}
}

func (m *Module) handle(w http.ResponseWriter, r *http.Request) {
	telemetry.AddActiveConn(moduleName, 1)
	defer telemetry.AddActiveConn(moduleName, -1)

	meta := m.extractMeta(r)
	m.logVaultToken(meta, r)

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

	cleanPath := strings.TrimRight(r.URL.Path, "/")
	if cleanPath == "" {
		cleanPath = "/"
	}

	isList := r.Method == "LIST" || (r.Method == http.MethodGet && strings.EqualFold(r.URL.Query().Get("list"), "true"))

	switch {
	case cleanPath == "/v1/sys/health" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		m.handleHealth(w, r, meta)
	case cleanPath == "/v1/sys/seal-status" && r.Method == http.MethodGet:
		m.handleSealStatus(w, r, meta)
	case cleanPath == "/v1/auth/token/lookup-self" && r.Method == http.MethodGet:
		m.handleLookupSelf(w, r, meta)
	case cleanPath == "/v1/sys/mounts" && r.Method == http.MethodGet:
		m.handleMounts(w, r, meta)
	case isList && (cleanPath == "/v1/secret/metadata" || strings.HasPrefix(cleanPath, "/v1/secret/metadata/") ||
		cleanPath == "/v1/kv/metadata" || strings.HasPrefix(cleanPath, "/v1/kv/metadata/")):
		m.handleMetadataList(w, r, meta, cleanPath)
	case r.Method == http.MethodGet && (strings.HasPrefix(cleanPath, "/v1/secret/data/") || strings.HasPrefix(cleanPath, "/v1/kv/data/")):
		m.handleSecretData(w, r, meta, cleanPath)
	default:
		m.writeJSON(w, r, meta, http.StatusNotFound, "vault_not_found", core.TokenCounts{}, map[string]any{
			"errors": []string{},
		})
	}
}

func (m *Module) logVaultToken(meta reqMeta, r *http.Request) {
	token := strings.TrimSpace(r.Header.Get("X-Vault-Token"))
	if token == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			token = strings.TrimSpace(auth[7:])
		}
	}
	if token == "" {
		return
	}

	loggedToken := token
	if m.maskPasswords() && len(loggedToken) > 8 {
		loggedToken = loggedToken[:4] + "***" + loggedToken[len(loggedToken)-4:]
	}

	telemetry.IncAuthAttempt(moduleName, "vault_token", "accepted")
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "auth",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"token":     loggedToken,
			"token_len": len(token),
		}),
	})
}

func (m *Module) handleHealth(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	resp := map[string]any{
		"initialized":                  true,
		"sealed":                       false,
		"standby":                      false,
		"performance_standby":          false,
		"replication_performance_mode": "disabled",
		"replication_dr_mode":          "disabled",
		"server_time_utc":              meta.now.Unix(),
		"version":                      vaultVersion,
		"cluster_name":                 clusterName,
		"cluster_id":                   clusterID,
	}
	m.writeJSON(w, r, meta, http.StatusOK, "vault_health", core.TokenCounts{}, resp)
}

func (m *Module) handleSealStatus(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	resp := map[string]any{
		"type":          "shamir",
		"initialized":   true,
		"sealed":        false,
		"t":             3,
		"n":             5,
		"progress":      0,
		"nonce":         "",
		"version":       vaultVersion,
		"build_date":    "2024-09-18T14:21:05Z",
		"migration":     false,
		"cluster_name":  clusterName,
		"cluster_id":    clusterID,
		"recovery_seal": false,
		"storage_type":  "raft",
	}
	m.writeJSON(w, r, meta, http.StatusOK, "vault_seal_status", core.TokenCounts{}, resp)
}

func (m *Module) handleLookupSelf(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	tok := strings.TrimSpace(r.Header.Get("X-Vault-Token"))
	if tok == "" {
		tok = "hvs.CAESIF9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e"
	}
	resp := map[string]any{
		"request_id":     m.requestID("lookup-self:" + meta.campaignID),
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data": map[string]any{
			"accessor":         "acc_" + m.requestID("acc:" + tok)[:16],
			"creation_time":    meta.now.Add(-48 * time.Hour).Unix(),
			"creation_ttl":     2592000,
			"display_name":     "token-prod-deploy",
			"entity_id":        m.requestID("ent:" + meta.campaignID),
			"expire_time":      meta.now.Add(28 * 24 * time.Hour).Format(time.RFC3339),
			"explicit_max_ttl": 0,
			"id":               tok,
			"issue_time":       meta.now.Add(-48 * time.Hour).Format(time.RFC3339),
			"meta": map[string]string{
				"role": "ci-deployer",
				"env":  "prod",
			},
			"num_uses":  0,
			"orphan":    false,
			"path":      "auth/token/create",
			"policies":  []string{"default", "prod-read", "deploy"},
			"renewable": true,
			"ttl":       2419200,
			"type":      "service",
		},
	}
	m.writeJSON(w, r, meta, http.StatusOK, "vault_lookup_self", core.TokenCounts{}, resp)
}

func (m *Module) handleMounts(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	mkMount := func(typ, desc string, opts map[string]any) map[string]any {
		return map[string]any{
			"accessor":                typ + "_" + m.requestID("mnt:" + typ)[:8],
			"config":                  map[string]any{"default_lease_ttl": 0, "force_no_cache": false, "max_lease_ttl": 0},
			"description":             desc,
			"external_entropy_access": false,
			"local":                   false,
			"options":                 opts,
			"plugin_version":          "",
			"running_plugin_version":  "v" + vaultVersion + "+builtin.vault",
			"seal_wrap":               false,
			"type":                    typ,
			"uuid":                    m.requestID("uuid:" + typ),
		}
	}
	mounts := map[string]any{
		"secret/":    mkMount("kv", "production key/value secret store", map[string]any{"version": "2"}),
		"kv/":        mkMount("kv", "application kv v2 secrets", map[string]any{"version": "2"}),
		"database/":  mkMount("database", "dynamic postgres and redis credentials", nil),
		"aws/":       mkMount("aws", "AWS IAM STS credentials engine", nil),
		"cubbyhole/": mkMount("cubbyhole", "per-token private secret storage", nil),
		"sys/":       mkMount("system", "system endpoints used for control, policy and debugging", nil),
	}
	resp := map[string]any{
		"request_id":     m.requestID("mounts:" + meta.campaignID),
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data":           mounts,
	}
	for k, v := range mounts {
		resp[k] = v
	}
	m.writeJSON(w, r, meta, http.StatusOK, "vault_mounts", core.TokenCounts{}, resp)
}

func (m *Module) handleMetadataList(w http.ResponseWriter, r *http.Request, meta reqMeta, cleanPath string) {
	sub := ""
	switch {
	case strings.HasPrefix(cleanPath, "/v1/secret/metadata/"):
		sub = strings.TrimPrefix(cleanPath, "/v1/secret/metadata/")
	case strings.HasPrefix(cleanPath, "/v1/kv/metadata/"):
		sub = strings.TrimPrefix(cleanPath, "/v1/kv/metadata/")
	}
	sub = strings.Trim(sub, "/")

	var keys []string
	if sub == "" {
		keys = append(keys, secretKeys...)
	} else {
		prefix := sub + "/"
		for _, k := range secretKeys {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, strings.TrimPrefix(k, prefix))
			}
		}
		if len(keys) == 0 {
			keys = append(keys, secretKeys...)
		}
	}

	resp := map[string]any{
		"request_id":     m.requestID("list:" + cleanPath),
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data": map[string]any{
			"keys": keys,
		},
	}
	m.writeJSON(w, r, meta, http.StatusOK, "vault_list", core.TokenCounts{}, resp)
}

func (m *Module) issueCred(meta reqMeta) honeycreds.Cred {
	if m.deps != nil && m.deps.Creds != nil {
		return m.deps.Creds.Issue(meta.campaignSeed, meta.ipHash, moduleName)
	}
	return honeycreds.Cred{
		ID:       "vlt0000000000001",
		Username: "svc_vault_4b9e",
		Password: "Vlt#92cA!mQ",
	}
}

func (m *Module) awsCanaryKey(meta reqMeta) (accessKey, secretKey string) {
	const alphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var mac []byte
	if m.deps != nil && m.deps.Seeder != nil {
		mac = m.deps.Seeder.MAC("vault_aws_canary", meta.campaignSeed)
	} else {
		mac = []byte("fedcba9876543210fedcba9876543210")
	}
	var ak strings.Builder
	ak.WriteString("AKIA")
	for i := 0; i < 16; i++ {
		ak.WriteByte(alphaNum[int(mac[i%len(mac)])%len(alphaNum)])
	}
	sk := base64.StdEncoding.EncodeToString(mac)
	if len(sk) > 40 {
		sk = sk[:40]
	}
	return ak.String(), sk
}

func (m *Module) handleSecretData(w http.ResponseWriter, r *http.Request, meta reqMeta, cleanPath string) {
	secretPath := ""
	switch {
	case strings.HasPrefix(cleanPath, "/v1/secret/data/"):
		secretPath = strings.TrimPrefix(cleanPath, "/v1/secret/data/")
	case strings.HasPrefix(cleanPath, "/v1/kv/data/"):
		secretPath = strings.TrimPrefix(cleanPath, "/v1/kv/data/")
	}

	cred := m.issueCred(meta)
	awsKey, awsSecret := m.awsCanaryKey(meta)
	host := m.hostname()

	var genTokens core.TokenCounts
	var genPayload any
	if m.deps != nil && m.deps.Gen != nil {
		doc := m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindJSON,
			Protocol:    moduleName,
			Resource:    "secret:" + secretPath + ":" + meta.campaignID,
			TargetBytes: 8192,
			Vars: map[string]string{
				"hostname": host,
				"user":     cred.Username,
				"password": cred.Password,
				"canary":   awsKey,
			},
		})
		genTokens = doc.Tokens
		var parsed any
		if err := json.Unmarshal(doc.Body, &parsed); err == nil {
			genPayload = parsed
		} else {
			genPayload = string(doc.Body)
		}
	} else {
		genPayload = map[string]any{"cluster": clusterName, "host": host}
	}

	secretData := map[string]any{
		"path":                  secretPath,
		"username":              cred.Username,
		"password":              cred.Password,
		"ssh_deploy_user":       cred.Username,
		"ssh_deploy_pass":       cred.Password,
		"aws_access_key_id":     awsKey,
		"aws_secret_access_key": awsSecret,
		"aws_region":            "eu-central-1",
		"redis_url":             fmt.Sprintf("redis://:%s@redis-cache.prod.internal:6379/0", cred.Password),
		"postgres_dsn":          fmt.Sprintf("postgres://%s:%s@postgres-primary.prod.internal:5432/prod_ledger?sslmode=require", cred.Username, cred.Password),
		"llm_api_key":           "sk-prod-" + cred.ID + "-9f2a8c4e1b7d",
		"rotation_policy":       "30d-auto",
		"cluster_metadata":      genPayload,
	}

	resp := map[string]any{
		"request_id":     m.requestID("data:" + secretPath),
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data": map[string]any{
			"data": secretData,
			"metadata": map[string]any{
				"created_time":    "2026-03-10T14:22:18.412901Z",
				"custom_metadata": map[string]string{"owner": "platform-sre", "tier": "prod"},
				"deletion_time":   "",
				"destroyed":       false,
				"version":         4,
			},
		},
	}

	telemetry.IncCanaryHit("vault_secret")
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "canary",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Canary:      awsKey,
		Template:    "vault_secret_data",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"secret_path": secretPath,
			"cred_id":     cred.ID,
			"aws_canary":  awsKey,
		}),
	})

	m.writeJSON(w, r, meta, http.StatusOK, "vault_secret_data", genTokens, resp)
}

func (m *Module) writeJSON(w http.ResponseWriter, r *http.Request, meta reqMeta, status int, template string, genTokens core.TokenCounts, v any) {
	b, _ := json.Marshal(v)
	b = append(b, '\n')

	tokens := genTokens
	if tokens.O200k == 0 {
		tokens = estimateTokens(len(b))
	} else {
		est := estimateTokens(len(b))
		if est.O200k > tokens.O200k {
			tokens = est
		}
	}

	telemetry.IncTokensBurned(moduleName, "o200k", meta.actorClass, tokens.O200k)
	telemetry.IncTokensBurned(moduleName, "claude", meta.actorClass, tokens.Claude)
	telemetry.IncTokensBurned(moduleName, "sp", meta.actorClass, tokens.SP)
	telemetry.AddEstimatedUSD("frontier", float64(tokens.O200k)*(usdPerMillionO200k/1_000_000.0))

	m.emitEvent(telemetry.Event{
		TS:               meta.now,
		Type:             "request",
		CampaignID:       meta.campaignID,
		SrcIPHash:        meta.ipHash,
		Protocol:         moduleName,
		Module:           moduleName,
		Persona:          m.persona(),
		Template:         template,
		ThinkTimeMs:      meta.thinkMs,
		BytesSent:        int64(len(b)),
		StreamCompletion: 1.0,
		Tokens:           tokens,
		Estimated:        true,
		ActorClass:       meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"status": status,
		}),
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

func (m *Module) requestID(resource string) string {
	var b [16]byte
	if m.deps != nil && m.deps.Seeder != nil {
		mac := m.deps.Seeder.MAC("vault_reqid", resource)
		copy(b[:], mac[:16])
	} else {
		for i := range b {
			b[i] = byte(i*13 + len(resource))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func estimateTokens(byteLen int) core.TokenCounts {
	if byteLen <= 0 {
		return core.TokenCounts{}
	}
	o := int64((byteLen + 2) / 3)
	if o < 1 {
		o = 1
	}
	return core.TokenCounts{
		O200k:  o,
		Claude: int64(float64(o) * 1.10),
		SP:     int64(float64(o) * 1.15),
	}
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
