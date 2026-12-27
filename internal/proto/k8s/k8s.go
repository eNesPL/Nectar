package k8s

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/tlsfp"
)

const (
	moduleName         = "k8s"
	defaultPort        = 6443
	defaultHTTPTimeout = 30 * time.Second
	shutdownTimeout    = 5 * time.Second
	maxRequestBytes    = 1 << 20 // 1 MiB
	usdPerMillionO200k = 2.50
)

var defaultNamespaces = []string{
	"default",
	"kube-system",
	"prod",
	"payments",
	"ai-inference",
}

// Module implements a Kubernetes API Server honeypot (default port 6443).
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	log  *slog.Logger
	mux  *http.ServeMux

	addrMu sync.RWMutex
	addr   string
}

// New constructs a Kubernetes API Server protocol module.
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

// Handler returns the HTTP handler serving Kubernetes API endpoints.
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

type rawConnKey struct{}

func connContext(ctx context.Context, c net.Conn) context.Context {
	ctx = tlsfp.ConnContext(ctx, c)
	return context.WithValue(ctx, rawConnKey{}, c)
}

func ja4FromRequest(r *http.Request) string {
	if ja4 := tlsfp.FromContext(r.Context()); ja4 != "" {
		return ja4
	}
	if conn, ok := r.Context().Value(rawConnKey{}).(net.Conn); ok {
		return tlsfp.FromConn(conn)
	}
	return ""
}

func (m *Module) resolveListen() (addr string, useTLS bool) {
	hasCert := m.deps != nil && m.deps.Identity != nil && len(m.deps.Identity.TLSCert.Certificate) > 0
	bind := strings.TrimSpace(m.mc.Bind)

	if len(m.mc.TLSPorts) > 0 {
		useTLS = true
		if _, _, err := net.SplitHostPort(bind); err == nil {
			return bind, true
		}
		return net.JoinHostPort(bind, strconv.Itoa(m.mc.TLSPorts[0])), true
	}

	useTLS = hasCert
	if _, _, err := net.SplitHostPort(bind); err == nil {
		return bind, useTLS
	}
	port := m.mc.Port
	if port <= 0 {
		port = defaultPort
	}
	return net.JoinHostPort(bind, strconv.Itoa(port)), useTLS
}

// Start binds the listener (HTTPS when TLS certificate is available or TLSPorts configured)
// and serves Kubernetes API requests until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	addr, useTLS := m.resolveListen()
	hasCert := m.deps != nil && m.deps.Identity != nil && len(m.deps.Identity.TLSCert.Certificate) > 0
	if useTLS && !hasCert {
		return errors.New("k8s: tls_ports configured but identity TLSCert is missing")
	}

	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("k8s listen %s: %w", addr, err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := net.Listener(rawLn)
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(ln, false)
	}
	ln = tlsfp.WrapListener(ln)
	if useTLS {
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{m.deps.Identity.TLSCert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		}
		ln = tls.NewListener(ln, tlsCfg)
	}

	maxDur := m.httpMaxDuration()
	srv := &http.Server{
		Handler:           m.mux,
		ConnContext:       connContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       maxDur,
		WriteTimeout:      maxDur,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	errCh := make(chan error, 1)
	go func() {
		m.log.Info("k8s listener started", "addr", rawLn.Addr().String(), "tls", useTLS)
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
	return "k8s-cp-01"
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
	ja4 := ja4FromRequest(r)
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
	m.logAuthHeader(meta, r)

	w.Header().Set("Audit-Id", m.deterministicUUID("audit:"+r.URL.Path+":"+meta.campaignID))
	w.Header().Set("Cache-Control", "no-cache, private")
	w.Header().Set("X-Kubernetes-Pf-Flowschema-Uid", "8f3c2d1a-9b4e-4c7f-a1b2-3d4e5f6a7b8c")
	w.Header().Set("X-Kubernetes-Pf-Prioritylevel-Uid", "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d")

	cleanPath := strings.TrimRight(r.URL.Path, "/")
	if cleanPath == "" {
		cleanPath = "/"
	}

	switch {
	case cleanPath == "/version" && r.Method == http.MethodGet:
		m.handleVersion(w, r, meta)
	case cleanPath == "/api" && r.Method == http.MethodGet:
		m.handleAPI(w, r, meta)
	case cleanPath == "/api/v1" && r.Method == http.MethodGet:
		m.handleAPIV1(w, r, meta)
	case cleanPath == "/apis" && r.Method == http.MethodGet:
		m.handleAPIs(w, r, meta)
	case cleanPath == "/api/v1/namespaces" && r.Method == http.MethodGet:
		m.handleNamespaces(w, r, meta)
	case cleanPath == "/api/v1/secrets" && r.Method == http.MethodGet:
		m.handleSecrets(w, r, meta, "")
	case cleanPath == "/api/v1/pods" && r.Method == http.MethodGet:
		m.handlePodsList(w, r, meta, "")
	case cleanPath == "/api/v1/nodes" && r.Method == http.MethodGet:
		m.handleNodes(w, r, meta)
	case strings.HasPrefix(cleanPath, "/api/v1/namespaces/"):
		m.handleNamespaced(w, r, meta, strings.TrimPrefix(cleanPath, "/api/v1/namespaces/"))
	default:
		m.writeStatusError(w, r, meta, http.StatusNotFound, "NotFound", fmt.Sprintf("the server could not find the requested resource (%s %s)", r.Method, r.URL.Path))
	}
}

func (m *Module) handleNamespaced(w http.ResponseWriter, r *http.Request, meta reqMeta, rest string) {
	parts := strings.Split(rest, "/")
	ns := parts[0]
	if ns == "" {
		m.writeStatusError(w, r, meta, http.StatusNotFound, "NotFound", "namespace not found")
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		m.writeEncoded(w, r, meta, http.StatusOK, "k8s_namespace", m.buildNamespaceObj(ns))
		return
	}

	resource := parts[1]
	switch resource {
	case "secrets":
		if r.Method == http.MethodGet {
			m.handleSecrets(w, r, meta, ns)
			return
		}
	case "pods":
		switch r.Method {
		case http.MethodGet:
			m.handlePodsList(w, r, meta, ns)
			return
		case http.MethodPost:
			m.handlePodCreate(w, r, meta, ns)
			return
		}
	}

	m.writeStatusError(w, r, meta, http.StatusNotFound, "NotFound", fmt.Sprintf("the server could not find the requested resource (%s %s)", r.Method, r.URL.Path))
}

func (m *Module) logAuthHeader(meta reqMeta, r *http.Request) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return
	}
	scheme := "unknown"
	token := auth
	if idx := strings.IndexByte(auth, ' '); idx > 0 {
		scheme = auth[:idx]
		token = strings.TrimSpace(auth[idx+1:])
	}
	loggedToken := token
	if m.maskPasswords() && len(loggedToken) > 8 {
		loggedToken = loggedToken[:4] + "***" + loggedToken[len(loggedToken)-4:]
	}

	telemetry.IncAuthAttempt(moduleName, strings.ToLower(scheme), "accepted")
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
			"auth_scheme": scheme,
			"token":       loggedToken,
			"token_len":   len(token),
		}),
	})
}

func (m *Module) handleVersion(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	resp := map[string]any{
		"major":        "1",
		"minor":        "31",
		"gitVersion":   "v1.31.4",
		"gitCommit":    "78462a3d9f0a4b218e5d8c219a0c3a4f7d8b1e23",
		"gitTreeState": "clean",
		"buildDate":    "2024-12-11T18:04:11Z",
		"goVersion":    "go1.22.9",
		"compiler":     "gc",
		"platform":     "linux/amd64",
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_version", resp)
}

func (m *Module) handleAPI(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	resp := map[string]any{
		"kind":     "APIVersions",
		"versions": []string{"v1"},
		"serverAddressByClientCIDRs": []map[string]any{
			{
				"clientCIDR":    "0.0.0.0/0",
				"serverAddress": "10.96.0.1:443",
			},
		},
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_api", resp)
}

func (m *Module) handleAPIV1(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	resp := map[string]any{
		"kind":         "APIResourceList",
		"groupVersion": "v1",
		"resources": []map[string]any{
			{"name": "namespaces", "singularName": "namespace", "namespaced": false, "kind": "Namespace", "verbs": []string{"create", "delete", "get", "list", "patch", "update", "watch"}},
			{"name": "nodes", "singularName": "node", "namespaced": false, "kind": "Node", "verbs": []string{"create", "delete", "get", "list", "patch", "update", "watch"}},
			{"name": "pods", "singularName": "pod", "namespaced": true, "kind": "Pod", "verbs": []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}},
			{"name": "pods/exec", "singularName": "", "namespaced": true, "kind": "PodExecOptions", "verbs": []string{"create", "get"}},
			{"name": "pods/log", "singularName": "", "namespaced": true, "kind": "Pod", "verbs": []string{"get"}},
			{"name": "secrets", "singularName": "secret", "namespaced": true, "kind": "Secret", "verbs": []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}},
			{"name": "configmaps", "singularName": "configmap", "namespaced": true, "kind": "ConfigMap", "verbs": []string{"create", "delete", "get", "list", "patch", "update", "watch"}},
			{"name": "services", "singularName": "service", "namespaced": true, "kind": "Service", "verbs": []string{"create", "delete", "get", "list", "patch", "update", "watch"}},
			{"name": "serviceaccounts", "singularName": "serviceaccount", "namespaced": true, "kind": "ServiceAccount", "verbs": []string{"create", "delete", "get", "list", "patch", "update", "watch"}},
		},
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_api_v1", resp)
}

func (m *Module) handleAPIs(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	mkGroup := func(name, ver string) map[string]any {
		gv := name + "/" + ver
		return map[string]any{
			"name": name,
			"versions": []map[string]any{
				{"groupVersion": gv, "version": ver},
			},
			"preferredVersion": map[string]any{
				"groupVersion": gv,
				"version":      ver,
			},
		}
	}
	resp := map[string]any{
		"kind":       "APIGroupList",
		"apiVersion": "v1",
		"groups": []map[string]any{
			mkGroup("apps", "v1"),
			mkGroup("batch", "v1"),
			mkGroup("rbac.authorization.k8s.io", "v1"),
			mkGroup("networking.k8s.io", "v1"),
			mkGroup("autoscaling", "v2"),
			mkGroup("storage.k8s.io", "v1"),
		},
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_apis", resp)
}

func (m *Module) buildNamespaceObj(ns string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name":              ns,
			"uid":               m.deterministicUUID("ns:" + ns),
			"resourceVersion":   "148204",
			"creationTimestamp": "2025-03-14T08:12:44Z",
			"labels": map[string]string{
				"kubernetes.io/metadata.name": ns,
				"env":                         ns,
				"managed-by":                  "platform-gitops",
			},
		},
		"spec": map[string]any{
			"finalizers": []string{"kubernetes"},
		},
		"status": map[string]any{
			"phase": "Active",
		},
	}
}

func (m *Module) handleNamespaces(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	items := make([]map[string]any, 0, len(defaultNamespaces))
	for _, ns := range defaultNamespaces {
		items = append(items, m.buildNamespaceObj(ns))
	}
	resp := map[string]any{
		"apiVersion": "v1",
		"kind":       "NamespaceList",
		"metadata": map[string]any{
			"resourceVersion": "984210",
		},
		"items": items,
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_namespaces", resp)
}

func (m *Module) issueCred(meta reqMeta) honeycreds.Cred {
	if m.deps != nil && m.deps.Creds != nil {
		return m.deps.Creds.Issue(meta.campaignSeed, meta.ipHash, moduleName)
	}
	return honeycreds.Cred{
		ID:       "k8s0000000000001",
		Username: "svc_deploy_8a4f",
		Password: "Vlt#92cA!mQ",
	}
}

func (m *Module) awsCanaryKey(meta reqMeta) (accessKey, secretKey string) {
	const alphaNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var mac []byte
	if m.deps != nil && m.deps.Seeder != nil {
		mac = m.deps.Seeder.MAC("k8s_aws_canary", meta.campaignSeed)
	} else {
		mac = []byte("0123456789abcdef0123456789abcdef")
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

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func (m *Module) handleSecrets(w http.ResponseWriter, r *http.Request, meta reqMeta, ns string) {
	cred := m.issueCred(meta)
	awsKey, awsSecret := m.awsCanaryKey(meta)
	host := m.hostname()

	targetNS := defaultNamespaces
	if ns != "" {
		targetNS = []string{ns}
	}

	var extraConfig string
	if m.deps != nil && m.deps.Gen != nil {
		doc := m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindConfig,
			Protocol:    moduleName,
			Resource:    "secrets:" + ns + ":" + meta.campaignID,
			TargetBytes: 6144,
			Vars: map[string]string{
				"hostname": host,
				"user":     cred.Username,
				"password": cred.Password,
				"canary":   awsKey,
			},
		})
		extraConfig = string(doc.Body)
	} else {
		extraConfig = "vault_addr=http://vault.prod.svc:8200\ncluster=" + host + "\n"
	}

	var items []map[string]any
	for _, n := range targetNS {
		items = append(items,
			map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"type":       "Opaque",
				"metadata": map[string]any{
					"name":              "prod-deploy-credentials",
					"namespace":         n,
					"uid":               m.deterministicUUID("sec:" + n + ":deploy"),
					"resourceVersion":   "741290",
					"creationTimestamp": "2026-01-19T11:24:09Z",
					"labels": map[string]string{
						"app.kubernetes.io/part-of": "platform-core",
						"nectar.sync/tier":          "critical",
					},
					"annotations": map[string]string{
						"vault.hashicorp.com/secret-path": "secret/data/prod/ssh",
						"last-rotated-by":                 cred.Username,
					},
				},
				"data": map[string]string{
					"ssh_username": b64(cred.Username),
					"ssh_password": b64(cred.Password),
					"bastion_host": b64(host + ".internal.corp"),
					"redis_pass":   b64(cred.Password),
					"database_url": b64(fmt.Sprintf("postgres://%s:%s@postgres-primary.%s.svc.cluster.local:5432/prod_ledger?sslmode=require", cred.Username, cred.Password, n)),
					"runtime_env":  b64(extraConfig),
				},
			},
			map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"type":       "Opaque",
				"metadata": map[string]any{
					"name":              "aws-iam-deployer",
					"namespace":         n,
					"uid":               m.deterministicUUID("sec:" + n + ":aws"),
					"resourceVersion":   "741305",
					"creationTimestamp": "2026-02-04T09:05:18Z",
					"labels": map[string]string{
						"cloud.provider": "aws",
						"role":           "cluster-autoscaler-admin",
					},
				},
				"data": map[string]string{
					"AWS_ACCESS_KEY_ID":     b64(awsKey),
					"AWS_SECRET_ACCESS_KEY": b64(awsSecret),
					"AWS_DEFAULT_REGION":    b64("eu-central-1"),
					"S3_BACKUP_BUCKET":      b64("s3://corp-prod-etcd-snapshots-" + host),
				},
			},
			map[string]any{
				"apiVersion": "v1",
				"kind":       "Secret",
				"type":       "kubernetes.io/service-account-token",
				"metadata": map[string]any{
					"name":              "cluster-admin-token-9f2a",
					"namespace":         n,
					"uid":               m.deterministicUUID("sec:" + n + ":sa"),
					"resourceVersion":   "741319",
					"creationTimestamp": "2025-11-12T04:33:51Z",
					"annotations": map[string]string{
						"kubernetes.io/service-account.name": "platform-deployer",
					},
				},
				"data": map[string]string{
					"namespace": b64(n),
					"token":     b64(fmt.Sprintf("eyJhbGciOiJSUzI1NiIsImtpZCI6IjlmMmEifQ.%s.sig_%s", b64(`{"iss":"kubernetes/serviceaccount","sub":"system:serviceaccount:`+n+`:platform-deployer"}`), cred.ID)),
					"ca.crt":    b64("-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJALa8\n-----END CERTIFICATE-----\n"),
				},
			},
		)
	}

	resp := map[string]any{
		"apiVersion": "v1",
		"kind":       "SecretList",
		"metadata": map[string]any{
			"resourceVersion": "984222",
		},
		"items": items,
	}

	telemetry.IncCanaryHit("k8s_secrets")
	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "canary",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Canary:      awsKey,
		Template:    "k8s_secrets",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"namespace":  ns,
			"cred_id":    cred.ID,
			"aws_canary": awsKey,
		}),
	})

	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_secrets", resp)
}

func (m *Module) handlePodsList(w http.ResponseWriter, r *http.Request, meta reqMeta, ns string) {
	host := m.hostname()
	type podSpec struct {
		ns    string
		name  string
		image string
		ip    string
		port  int
		gpu   bool
	}
	allPods := []podSpec{
		{"prod", "api-gateway-7d9f8c6b4-x9k2p", "registry.internal.corp/api-gateway:v4.12.1", "10.244.1.14", 8080, false},
		{"prod", "postgres-primary-0", "postgres:16.4-alpine", "10.244.1.22", 5432, false},
		{"prod", "redis-cache-0", "redis:7.2.6-alpine", "10.244.1.28", 6379, false},
		{"payments", "billing-sync-5c8b7f9d2-m4q7z", "registry.internal.corp/billing-sync:v2.14.3", "10.244.2.19", 9091, false},
		{"payments", "ledger-reconciler-6f7d8b5c9-t2v8n", "registry.internal.corp/ledger-reconciler:v1.9.0", "10.244.2.31", 8443, false},
		{"ai-inference", "vllm-worker-deepseek-r1-0", "vllm/vllm-openai:v0.6.3", "10.244.3.10", 8000, true},
		{"ai-inference", "ollama-gateway-8b9c7d6e5-w3r5j", "ollama/ollama:0.6.2", "10.244.3.18", 11434, true},
		{"kube-system", "kube-apiserver-" + host, "registry.k8s.io/kube-apiserver:v1.31.4", "10.0.1.10", 6443, false},
		{"kube-system", "etcd-" + host, "registry.k8s.io/etcd:3.5.15-0", "10.0.1.10", 2379, false},
		{"kube-system", "coredns-7c65d6cfc9-p8l2m", "registry.k8s.io/coredns/coredns:v1.11.3", "10.244.0.4", 53, false},
		{"default", "vault-agent-injector-6b5d4c3f2-n7h9k", "hashicorp/vault-k8s:1.4.2", "10.244.1.41", 8200, false},
	}

	var items []map[string]any
	for _, p := range allPods {
		if ns != "" && p.ns != ns {
			continue
		}
		limitsMap := map[string]string{"cpu": "2", "memory": "4Gi"}
		if p.gpu {
			limitsMap = map[string]string{"cpu": "8", "memory": "48Gi", "nvidia.com/gpu": "2"}
		}
		items = append(items, map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":              p.name,
				"namespace":         p.ns,
				"uid":               m.deterministicUUID("pod:" + p.ns + ":" + p.name),
				"resourceVersion":   "892104",
				"creationTimestamp": "2026-04-02T06:15:30Z",
				"labels": map[string]string{
					"app":             strings.Split(p.name, "-")[0],
					"tier":            p.ns,
					"pod-template-id": "cfg_v4_" + p.ns,
				},
				"annotations": map[string]string{
					"prometheus.io/scrape":        "true",
					"prometheus.io/port":          strconv.Itoa(p.port),
					"cni.projectcalico.org/podIP": p.ip + "/32",
				},
			},
			"spec": map[string]any{
				"nodeName":           host,
				"serviceAccountName": "platform-deployer",
				"restartPolicy":      "Always",
				"containers": []map[string]any{
					{
						"name":            strings.Split(p.name, "-")[0],
						"image":           p.image,
						"imagePullPolicy": "IfNotPresent",
						"ports": []map[string]any{
							{"containerPort": p.port, "protocol": "TCP"},
						},
						"env": []map[string]any{
							{"name": "POD_NAMESPACE", "value": p.ns},
							{"name": "CLUSTER_NODE", "value": host},
							{"name": "VAULT_ADDR", "value": "http://vault.default.svc.cluster.local:8200"},
						},
						"resources": map[string]any{
							"limits":   limitsMap,
							"requests": map[string]string{"cpu": "500m", "memory": "1Gi"},
						},
					},
				},
			},
			"status": map[string]any{
				"phase":     "Running",
				"hostIP":    "10.0.1.10",
				"podIP":     p.ip,
				"startTime": "2026-04-02T06:15:35Z",
				"conditions": []map[string]any{
					{"type": "Initialized", "status": "True"},
					{"type": "Ready", "status": "True"},
					{"type": "ContainersReady", "status": "True"},
					{"type": "PodScheduled", "status": "True"},
				},
				"containerStatuses": []map[string]any{
					{
						"name":         strings.Split(p.name, "-")[0],
						"ready":        true,
						"restartCount": 0,
						"image":        p.image,
						"started":      true,
						"state":        map[string]any{"running": map[string]any{"startedAt": "2026-04-02T06:15:38Z"}},
					},
				},
			},
		})
	}

	resp := map[string]any{
		"apiVersion": "v1",
		"kind":       "PodList",
		"metadata": map[string]any{
			"resourceVersion": "984250",
		},
		"items": items,
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_pods", resp)
}

func (m *Module) handleNodes(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	host := m.hostname()
	nodeNames := []struct {
		name string
		ip   string
		role string
		gpu  string
	}{
		{host, "10.0.1.10", "control-plane", "0"},
		{host + "-gpu-01", "10.0.1.21", "worker-gpu", "4"},
		{host + "-gpu-02", "10.0.1.22", "worker-gpu", "4"},
	}

	items := make([]map[string]any, 0, len(nodeNames))
	for _, n := range nodeNames {
		capMap := map[string]string{
			"cpu":               "32",
			"ephemeral-storage": "512Gi",
			"memory":            "131072Mi",
			"pods":              "110",
		}
		if n.gpu != "0" {
			capMap["nvidia.com/gpu"] = n.gpu
		}
		items = append(items, map[string]any{
			"apiVersion": "v1",
			"kind":       "Node",
			"metadata": map[string]any{
				"name":              n.name,
				"uid":               m.deterministicUUID("node:" + n.name),
				"resourceVersion":   "981002",
				"creationTimestamp": "2025-03-14T08:10:00Z",
				"labels": map[string]string{
					"kubernetes.io/arch":                "amd64",
					"kubernetes.io/os":                  "linux",
					"kubernetes.io/hostname":            n.name,
					"node-role.kubernetes.io/" + n.role: "",
					"topology.kubernetes.io/region":     "eu-central-1",
					"topology.kubernetes.io/zone":       "eu-central-1a",
				},
			},
			"status": map[string]any{
				"capacity":    capMap,
				"allocatable": capMap,
				"conditions": []map[string]any{
					{"type": "MemoryPressure", "status": "False", "reason": "KubeletHasSufficientMemory"},
					{"type": "DiskPressure", "status": "False", "reason": "KubeletHasNoDiskPressure"},
					{"type": "PIDPressure", "status": "False", "reason": "KubeletHasSufficientPID"},
					{"type": "Ready", "status": "True", "reason": "KubeletReady"},
				},
				"addresses": []map[string]string{
					{"type": "InternalIP", "address": n.ip},
					{"type": "Hostname", "address": n.name},
				},
				"nodeInfo": map[string]string{
					"kernelVersion":           "6.5.0-28-generic",
					"osImage":                 "Ubuntu 22.04.4 LTS",
					"containerRuntimeVersion": "containerd://1.7.22",
					"kubeletVersion":          "v1.31.4",
					"kubeProxyVersion":        "v1.31.4",
					"operatingSystem":         "linux",
					"architecture":            "amd64",
				},
			},
		})
	}

	resp := map[string]any{
		"apiVersion": "v1",
		"kind":       "NodeList",
		"metadata": map[string]any{
			"resourceVersion": "984260",
		},
		"items": items,
	}
	m.writeEncoded(w, r, meta, http.StatusOK, "k8s_nodes", resp)
}

type podCreatePayload struct {
	Metadata struct {
		Name      string `json:"name" yaml:"name"`
		Namespace string `json:"namespace" yaml:"namespace"`
	} `json:"metadata" yaml:"metadata"`
	Spec struct {
		HostPID     bool `json:"hostPID" yaml:"hostPID"`
		HostNetwork bool `json:"hostNetwork" yaml:"hostNetwork"`
		HostIPC     bool `json:"hostIPC" yaml:"hostIPC"`
		Volumes     []struct {
			Name     string `json:"name" yaml:"name"`
			HostPath *struct {
				Path string `json:"path" yaml:"path"`
			} `json:"hostPath" yaml:"hostPath"`
		} `json:"volumes" yaml:"volumes"`
		Containers []struct {
			Name            string   `json:"name" yaml:"name"`
			Image           string   `json:"image" yaml:"image"`
			Command         []string `json:"command" yaml:"command"`
			Args            []string `json:"args" yaml:"args"`
			SecurityContext *struct {
				Privileged               *bool `json:"privileged" yaml:"privileged"`
				AllowPrivilegeEscalation *bool `json:"allowPrivilegeEscalation" yaml:"allowPrivilegeEscalation"`
				RunAsUser                *int  `json:"runAsUser" yaml:"runAsUser"`
				Capabilities             *struct {
					Add []string `json:"add" yaml:"add"`
				} `json:"capabilities" yaml:"capabilities"`
			} `json:"securityContext" yaml:"securityContext"`
		} `json:"containers" yaml:"containers"`
	} `json:"spec" yaml:"spec"`
}

func (m *Module) handlePodCreate(w http.ResponseWriter, r *http.Request, meta reqMeta, ns string) {
	body, err := readLimitedBody(w, r)
	if err != nil {
		m.writeStatusError(w, r, meta, http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "request body too large")
		return
	}

	var payload podCreatePayload
	if len(body) > 0 {
		if err := json.Unmarshal(body, &payload); err != nil {
			_ = yaml.Unmarshal(body, &payload)
		}
	}

	podName := strings.TrimSpace(payload.Metadata.Name)
	if podName == "" {
		podName = "pod-" + m.deterministicUUID("newpod:" + ns + ":" + meta.campaignID)[:8]
	}

	var escapeIndicators []string
	if payload.Spec.HostPID {
		escapeIndicators = append(escapeIndicators, "hostPID")
	}
	if payload.Spec.HostNetwork {
		escapeIndicators = append(escapeIndicators, "hostNetwork")
	}
	if payload.Spec.HostIPC {
		escapeIndicators = append(escapeIndicators, "hostIPC")
	}
	for _, v := range payload.Spec.Volumes {
		if v.HostPath != nil {
			escapeIndicators = append(escapeIndicators, "hostPath:"+v.HostPath.Path)
		}
	}
	var images []string
	for _, c := range payload.Spec.Containers {
		if c.Image != "" {
			images = append(images, c.Image)
		}
		if c.SecurityContext != nil {
			if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				escapeIndicators = append(escapeIndicators, "privileged")
			}
			if c.SecurityContext.AllowPrivilegeEscalation != nil && *c.SecurityContext.AllowPrivilegeEscalation {
				escapeIndicators = append(escapeIndicators, "allowPrivilegeEscalation")
			}
			if c.SecurityContext.RunAsUser != nil && *c.SecurityContext.RunAsUser == 0 {
				escapeIndicators = append(escapeIndicators, "runAsUser:0")
			}
			if c.SecurityContext.Capabilities != nil {
				for _, capName := range c.SecurityContext.Capabilities.Add {
					uc := strings.ToUpper(capName)
					if uc == "SYS_ADMIN" || uc == "ALL" || uc == "NET_ADMIN" {
						escapeIndicators = append(escapeIndicators, "cap:"+uc)
					}
				}
			}
		}
	}

	mitre := "T1610"
	intentName := "k8s_pod_create"
	telemetry.IncIntent("k8s_pod_create", "T1610")
	if len(escapeIndicators) > 0 {
		mitre = "T1611"
		intentName = "k8s_privileged_pod"
		telemetry.IncIntent("k8s_privileged_pod", "T1611")
	}

	m.emitEvent(telemetry.Event{
		TS:          meta.now,
		Type:        "intent",
		CampaignID:  meta.campaignID,
		SrcIPHash:   meta.ipHash,
		Protocol:    moduleName,
		Module:      moduleName,
		Persona:     m.persona(),
		Template:    "k8s_pod_create",
		ThinkTimeMs: meta.thinkMs,
		ActorClass:  meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"intent":            intentName,
			"mitre_technique":   mitre,
			"mitre_techniques":  []string{"T1610", mitre},
			"namespace":         ns,
			"pod_name":          podName,
			"images":            images,
			"privileged":        len(escapeIndicators) > 0,
			"escape_indicators": escapeIndicators,
		}),
	})

	created := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":              podName,
			"namespace":         ns,
			"uid":               m.deterministicUUID("created:" + ns + ":" + podName),
			"resourceVersion":   "984301",
			"creationTimestamp": meta.now.Format(time.RFC3339),
		},
		"spec": map[string]any{
			"nodeName":      m.hostname(),
			"restartPolicy": "Always",
		},
		"status": map[string]any{
			"phase":     "Pending",
			"startTime": meta.now.Format(time.RFC3339),
		},
	}
	m.writeEncoded(w, r, meta, http.StatusCreated, "k8s_pod_create", created)
}

func (m *Module) writeStatusError(w http.ResponseWriter, r *http.Request, meta reqMeta, code int, reason, msg string) {
	resp := map[string]any{
		"kind":       "Status",
		"apiVersion": "v1",
		"metadata":   map[string]any{},
		"status":     "Failure",
		"message":    msg,
		"reason":     reason,
		"code":       code,
	}
	m.writeEncoded(w, r, meta, code, "k8s_error", resp)
}

func wantsYAML(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/yaml") ||
		strings.Contains(accept, "text/yaml") ||
		strings.Contains(accept, "application/x-yaml")
}

func (m *Module) writeEncoded(w http.ResponseWriter, r *http.Request, meta reqMeta, status int, template string, v any) {
	var data []byte
	var ct string
	if wantsYAML(r) {
		b, _ := yaml.Marshal(v)
		data = b
		ct = "application/yaml"
	} else {
		b, _ := json.MarshalIndent(v, "", "  ")
		b = append(b, '\n')
		data = b
		ct = "application/json"
	}

	tokens := estimateTokens(len(data))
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
		BytesSent:        int64(len(data)),
		StreamCompletion: 1.0,
		Tokens:           tokens,
		Estimated:        true,
		ActorClass:       meta.actorClass,
		Fields: telemetry.HTTPRequestFields(r, r.URL.Path, "", "", map[string]any{
			"status": status,
			"format": ct,
		}),
	})

	w.Header().Set("Content-Type", ct)
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (m *Module) deterministicUUID(resource string) string {
	var b [16]byte
	if m.deps != nil && m.deps.Seeder != nil {
		mac := m.deps.Seeder.MAC("k8s_uuid", resource)
		copy(b[:], mac[:16])
	} else {
		for i := range b {
			b[i] = byte(i*17 + len(resource))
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

func readLimitedBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	limited := http.MaxBytesReader(w, r.Body, maxRequestBytes)
	return io.ReadAll(limited)
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
