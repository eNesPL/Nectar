package httpproto

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"path"
	"strconv"
	"strings"
	"sync"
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
	protoName = "http"

	robotsTagHeader = "X-Robots-Tag"
	robotsTagValue  = "noindex, nofollow, noarchive"

	defaultNginxVersion = "nginx/1.24.0"
	defaultHTTPTimeout  = 30 * time.Second
	shutdownTimeout     = 5 * time.Second

	// Pick TargetBytes in [46080, 90112] so core.Engine ±10% stays strictly inside 40-100 KB.
	labyrinthMinTarget = 46080
	labyrinthMaxTarget = 90112

	minDripBytes = 4096

	// Conservative blended USD estimate per 1M o200k tokens (matching telemetry store).
	usdPerMillionO200k = 2.50
)

// Module implements the HTTP/HTTPS decoy labyrinth, reactive probe emulation,
// decoy pentest paths, SEO whitelist, and upload quarantine.
type Module struct {
	deps *app.Deps
	cfg  config.ModuleConfig

	dripEnabled atomic.Bool
	qMu         sync.Mutex

	addrMu    sync.RWMutex
	httpAddrs []string
	tlsAddrs  []string
}

// New constructs a new HTTP/HTTPS protocol module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	if d == nil {
		d = &app.Deps{}
	}
	m := &Module{
		deps: d,
		cfg:  mc,
	}
	m.dripEnabled.Store(true)
	return m
}

// Name returns the module identifier.
func (m *Module) Name() string {
	return protoName
}

// SetDripEnabled toggles adaptive slow-drip streaming on large responses.
func (m *Module) SetDripEnabled(enabled bool) {
	m.dripEnabled.Store(enabled)
}

// Addrs returns the bound plain-HTTP listener addresses once Start has bound them.
func (m *Module) Addrs() []string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	out := make([]string, len(m.httpAddrs))
	copy(out, m.httpAddrs)
	return out
}

// TLSAddrs returns the bound HTTPS listener addresses once Start has bound them.
func (m *Module) TLSAddrs() []string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	out := make([]string, len(m.tlsAddrs))
	copy(out, m.tlsAddrs)
	return out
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

// Start binds all configured HTTP and HTTPS ports, wraps them with connection limits
// and JA4 TLS fingerprinting, and serves until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	ports := m.cfg.Ports
	if len(ports) == 0 && m.cfg.Port > 0 {
		ports = []int{m.cfg.Port}
	}
	tlsPorts := m.cfg.TLSPorts

	if len(ports) == 0 && len(tlsPorts) == 0 {
		<-ctx.Done()
		return nil
	}

	if len(tlsPorts) > 0 && (m.deps.Identity == nil || len(m.deps.Identity.TLSCert.Certificate) == 0) {
		return errors.New("httpproto: tls_ports configured but identity TLSCert is missing")
	}

	var listeners []net.Listener
	closeAll := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}

	type boundServer struct {
		ln     net.Listener
		srv    *http.Server
		isTLS  bool
		rawStr string
	}

	maxDur := m.httpMaxDuration()
	handler := m.Handler()
	var servers []boundServer
	var httpAddrs, tlsAddrs []string

	newServer := func() *http.Server {
		return &http.Server{
			Handler:           handler,
			ConnContext:       connContext,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       maxDur,
			WriteTimeout:      maxDur,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
	}

	bind := strings.TrimSpace(m.cfg.Bind)

	for _, p := range ports {
		addr := net.JoinHostPort(bind, strconv.Itoa(p))
		rawLn, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("httpproto: listen http %s: %w", addr, err)
		}
		listeners = append(listeners, rawLn)
		httpAddrs = append(httpAddrs, rawLn.Addr().String())

		ln := m.wrapBaseListener(rawLn)
		ln = tlsfp.WrapListener(ln)
		ln = &trackedListener{Listener: ln, proto: protoName}
		servers = append(servers, boundServer{
			ln:     ln,
			srv:    newServer(),
			rawStr: rawLn.Addr().String(),
		})
	}

	for _, p := range tlsPorts {
		addr := net.JoinHostPort(bind, strconv.Itoa(p))
		rawLn, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("httpproto: listen https %s: %w", addr, err)
		}
		listeners = append(listeners, rawLn)
		tlsAddrs = append(tlsAddrs, rawLn.Addr().String())

		ln := m.wrapBaseListener(rawLn)
		peekLn := tlsfp.WrapListener(ln)
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{m.deps.Identity.TLSCert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		}
		tlsLn := tls.NewListener(peekLn, tlsCfg)
		trackedLn := &trackedListener{Listener: tlsLn, proto: protoName}
		servers = append(servers, boundServer{
			ln:     trackedLn,
			srv:    newServer(),
			isTLS:  true,
			rawStr: rawLn.Addr().String(),
		})
	}

	m.addrMu.Lock()
	m.httpAddrs = httpAddrs
	m.tlsAddrs = tlsAddrs
	m.addrMu.Unlock()

	errCh := make(chan error, len(servers))
	var wg sync.WaitGroup
	for _, bs := range servers {
		wg.Add(1)
		go func(bs boundServer) {
			defer wg.Done()
			if err := bs.srv.Serve(bs.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("httpproto: serve %s: %w", bs.rawStr, err)
			}
		}(bs)
	}

	var firstErr error
	select {
	case <-ctx.Done():
	case err := <-errCh:
		firstErr = err
	}

	shCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, bs := range servers {
		_ = bs.srv.Shutdown(shCtx)
	}
	closeAll()
	wg.Wait()
	return firstErr
}

func (m *Module) wrapBaseListener(ln net.Listener) net.Listener {
	if m.deps.Limits != nil {
		return m.deps.Limits.WrapListener(ln, false)
	}
	return ln
}

// Handler returns the HTTP handler for decoy pages, probes, and uploads.
func (m *Module) Handler() http.Handler {
	return http.HandlerFunc(m.serveHTTP)
}


var sensitiveQueryKeys = map[string]struct{}{
	"access_token": {}, "api_key": {}, "apikey": {}, "auth": {}, "authorization": {},
	"code": {}, "credential": {}, "credentials": {}, "key": {}, "password": {}, "client_secret": {}, "refresh_token": {}, "jwt": {}, "api-key": {}, "access-token": {}, "client-secret": {}, "refresh-token": {},
	"passwd": {}, "secret": {}, "session": {}, "signature": {}, "token": {},
}

func redactRawQuery(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		key := part
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			key = key[:eq]
		}
		decoded, err := url.QueryUnescape(key)
		if err == nil {
			key = decoded
		}
		if _, sensitive := sensitiveQueryKeys[strings.ToLower(key)]; sensitive {
			parts[i] = key + "=[REDACTED]"
		}
	}
	out := strings.Join(parts, "&")
	if len(out) > 4096 {
		out = out[:4096] + "[TRUNCATED]"
	}
	return out
}

func requestTelemetryFields(r *http.Request, reqPath, ja4, ja4h string, extra ...map[string]any) map[string]any {
	fields := map[string]any{
		"method": r.Method,
		"path": truncateTelemetryValue(reqPath, 4096),
		"host": truncateTelemetryValue(r.Host, 512),
		"user_agent": truncateTelemetryValue(r.UserAgent(), 1024),
		"referer": truncateTelemetryValue(redactURLQuery(r.Referer()), 2048),
		"accept": truncateTelemetryValue(r.Header.Get("Accept"), 512),
		"content_type": truncateTelemetryValue(r.Header.Get("Content-Type"), 256),
		"ja4": ja4,
		"ja4h": ja4h,
	}
	if r.URL.RawQuery != "" {
		redacted := redactRawQuery(r.URL.RawQuery)
		fields["query"] = redacted
		fields["url"] = truncateTelemetryValue(reqPath+"?"+redacted, 8192)
	} else {
		fields["url"] = truncateTelemetryValue(reqPath, 8192)
	}
	if r.ContentLength >= 0 {
		fields["request_content_length"] = r.ContentLength
	}
	if r.Header.Get("Origin") != "" {
		fields["origin"] = truncateTelemetryValue(r.Header.Get("Origin"), 512)
	}
	for _, values := range extra {
		for key, value := range values {
			fields[key] = value
		}
	}
	return fields
}

func truncateTelemetryValue(value string, max int) string {
	if len(value) > max {
		return value[:max] + "[TRUNCATED]"
	}
	return value
}

func redactURLQuery(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.RawQuery == "" {
		return raw
	}
	parsed.RawQuery = redactRawQuery(parsed.RawQuery)
	return parsed.String()
}

var graphQLSecretLiteral = regexp.MustCompile("(?i)\\\\b(password|passwd|secret|token|api[_-]?key|client[_-]?secret)\\\\s*:\\\\s*(\"[^\"]*\"|'[^']*'|[^\\\\s,})]+)")

func graphQLTelemetryFields(body []byte) map[string]any {
	var payload struct {
		OperationName string `json:"operationName"`
		Query string `json:"query"`
	}
	if len(body) == 0 || json.Unmarshal(body, &payload) != nil {
		return nil
	}
	fields := map[string]any{}
	if payload.OperationName != "" {
		fields["graphql_operation_name"] = truncateTelemetryValue(payload.OperationName, 256)
	}
	if payload.Query != "" {
		safeQuery := graphQLSecretLiteral.ReplaceAllString(payload.Query, "$1:\"[REDACTED]\"")
		fields["graphql_query"] = truncateTelemetryValue(safeQuery, 8192)
	}
	return fields
}

func (m *Module) serveHTTP(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	w.Header().Set("Server", m.nginxVersion())

	clientIP := extractClientIP(r.RemoteAddr)
	ja4 := ja4FromRequest(r)
	ja4h := tlsfp.JA4H(r)
	ipHash := ""
	if m.deps.Seeder != nil {
		ipHash = m.deps.Seeder.IPHash(clientIP, now)
	}

	campaignSeed := ja4 + "|" + ja4h
	if ja4 == "" {
		campaignSeed += "|" + ipHash
	}
	campaignID := honeycreds.CampaignID(m.deps.Seeder, campaignSeed)

	reqPath := path.Clean("/" + r.URL.Path)

	// Zero-FP SEO whitelist (UA + embedded CIDR only, zero DNS).
	var claimedSEO bool
	if m.cfg.SEOWhitelist {
		var verified bool
		verified, claimedSEO = checkSEOBot(r.UserAgent(), clientIP)
		if verified {
			telemetry.IncFalsePositive("seo_bot_allowed")
			var body []byte
			var ct string
			if reqPath == "/robots.txt" {
				ct = "text/plain; charset=utf-8"
				body = cleanSEORobotsTxt()
			} else {
				ct = "text/html; charset=utf-8"
				body = cleanSEOPageHTML(m.hostname(), m.domain())
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(http.StatusOK)
			n, _ := w.Write(body)
			m.emitEvent(telemetry.Event{
				TS:         now,
				Type:       "request",
				CampaignID: campaignID,
				SrcIPHash:  ipHash,
				SrcIP:      clientIP,
				Protocol:   protoName,
				Module:     protoName,
				Persona:    m.persona(),
				BytesSent:  int64(n),
				ActorClass: "seo_bot",
				Fields: requestTelemetryFields(r, reqPath, ja4, ja4h),
			})
			return
		}
	}

	// All decoy responses include noindex/nofollow/noarchive.
	w.Header().Set(robotsTagHeader, robotsTagValue)

	var thinkTime time.Duration
	if m.deps.Tracker != nil && ipHash != "" {
		thinkTime = m.deps.Tracker.Observe(ipHash, now)
		telemetry.ObserveThinkTime(protoName, thinkTime.Seconds())
	}

	// Handle upload quarantine on POST/PUT (excluding /graphql).
	var bodyPreview []byte
	var qResults []quarantineResult
	if (r.Method == http.MethodPost || r.Method == http.MethodPut) && reqPath != "/graphql" {
		items, preview, _ := readUploadItems(r)
		bodyPreview = preview
		for _, item := range items {
			qr := m.quarantineItem(item)
			qResults = append(qResults, qr)
			fields := requestTelemetryFields(r, reqPath, ja4, ja4h)
			fields["sha256"] = qr.sha256
			fields["size_bytes"] = qr.sizeBytes
			fields["filename"] = qr.filename
			fields["quarantined"] = qr.quarantined
			if qr.droppedReason != "" {
				fields["dropped_reason"] = qr.droppedReason
			}
			m.emitEvent(telemetry.Event{
				TS:         now,
				Type:       "upload",
				CampaignID: campaignID,
				SrcIPHash:  ipHash,
				SrcIP:      clientIP,
				Protocol:   protoName,
				Module:     protoName,
				Persona:    m.persona(),
				Fields:     fields,
			})
		}
	} else if reqPath == "/graphql" && r.Body != nil {
		bodyPreview, _ = io.ReadAll(io.LimitReader(r.Body, 64<<10))
	}

	spoofedSEO := claimedSEO // UA claimed Googlebot/Bingbot but IP was outside embedded CIDRs.

	// Reactive probe emulation (Log4Shell, SSRF, RCE, LFI, SQLi).
	if vm := detectVulnProbe(r, bodyPreview); vm != nil {
		actorClass := classify.Classify(classify.Signals{
			UserAgent: r.UserAgent(),
			JA4:       ja4,
			ThinkTime: thinkTime,
			HitCanary: true,
		})
		ct, body := m.renderVulnResponse(r, vm, campaignSeed, ipHash)
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(body)

		fields := requestTelemetryFields(r, reqPath, ja4, ja4h)
		fields["kind"] = vm.kind
		fields["severity"] = vm.severity
		fields["location"] = vm.location
		fields["snippet"] = vm.snippet
		if spoofedSEO {
			fields["spoofed_seo"] = true
		}
		m.emitEvent(telemetry.Event{
			TS:          now,
			Type:        "vuln_probe",
			CampaignID:  campaignID,
			SrcIPHash:   ipHash,
			SrcIP:       clientIP,
			Protocol:    protoName,
			Module:      protoName,
			Persona:     m.persona(),
			ThinkTimeMs: thinkTime.Milliseconds(),
			BytesSent:   int64(n),
			ActorClass:  actorClass,
			Fields:      fields,
		})
		if vm.kind == vulnSSRF {
			telemetry.IncCanaryHit("ssrf_imds")
			m.emitEvent(telemetry.Event{
				TS:         now,
				Type:       "canary",
				CampaignID: campaignID,
				SrcIPHash:  ipHash,
				SrcIP:      clientIP,
				Protocol:   protoName,
				Module:     protoName,
				Persona:    m.persona(),
				Canary:     "ssrf_imds",
				ActorClass: actorClass,
				Fields: requestTelemetryFields(r, reqPath, ja4, ja4h, map[string]any{"source": "ssrf_imds"}),
			})
		}
		return
	}

	// If an upload was processed on a non-special path, return a realistic acceptance JSON.
	if len(qResults) > 0 {
		resp := map[string]any{
			"status":   "accepted",
			"received": len(qResults),
			"id":       qResults[0].sha256[:16],
		}
		b, _ := json.MarshalIndent(resp, "", "  ")
		b = append(b, '\n')
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(b)
		actorClass := classify.Classify(classify.Signals{
			UserAgent: r.UserAgent(),
			JA4:       ja4,
			ThinkTime: thinkTime,
			HitCanary: true,
		})
		m.emitEvent(telemetry.Event{
			TS:          now,
			Type:        "request",
			CampaignID:  campaignID,
			SrcIPHash:   ipHash,
			SrcIP:       clientIP,
			Protocol:    protoName,
			Module:      protoName,
			Persona:     m.persona(),
			ThinkTimeMs: thinkTime.Milliseconds(),
			BytesSent:   int64(n),
			ActorClass:  actorClass,
			Fields: requestTelemetryFields(r, reqPath, ja4, ja4h, map[string]any{
				"upload": true, "spoofed_seo": spoofedSEO,
			}),
		})
		return
	}

	// Route canary and decoy pentest paths.
	if ct, body, canary, template, handled := m.routeStaticDecoy(reqPath, campaignSeed, ipHash, bodyPreview); handled {
		actorClass := classify.Classify(classify.Signals{
			UserAgent: r.UserAgent(),
			JA4:       ja4,
			ThinkTime: thinkTime,
			HitCanary: canary != "",
		})
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(body)

		if canary != "" {
			telemetry.IncCanaryHit(canary)
			if canary == "llms_txt" || canary == "sitemap_internal" {
				m.emitEvent(telemetry.Event{
					TS:         now,
					Type:       "canary",
					CampaignID: campaignID,
					SrcIPHash:  ipHash,
					SrcIP:      clientIP,
					Protocol:   protoName,
					Module:     protoName,
					Persona:    m.persona(),
					Canary:     canary,
					ActorClass: actorClass,
					Fields: requestTelemetryFields(r, reqPath, ja4, ja4h),
				})
			}
		}

		fields := requestTelemetryFields(r, reqPath, ja4, ja4h)
		if reqPath == "/graphql" {
			for key, value := range graphQLTelemetryFields(bodyPreview) {
				fields[key] = value
			}
		}
		if spoofedSEO {
			fields["spoofed_seo"] = true
		}
		m.emitEvent(telemetry.Event{
			TS:          now,
			Type:        "request",
			CampaignID:  campaignID,
			SrcIPHash:   ipHash,
			SrcIP:       clientIP,
			Protocol:    protoName,
			Module:      protoName,
			Persona:     m.persona(),
			Canary:      canary,
			Template:    template,
			ThinkTimeMs: thinkTime.Milliseconds(),
			BytesSent:   int64(n),
			ActorClass:  actorClass,
			Fields:      fields,
		})
		return
	}

	// Deterministic infinite labyrinth (40-100 KB).
	m.serveLabyrinth(w, r, now, reqPath, clientIP, ipHash, ja4, ja4h, campaignID, thinkTime, spoofedSEO)
}

func (m *Module) routeStaticDecoy(reqPath, campaignSeed, ipHash string, bodyPreview []byte) (ct string, body []byte, canary, template string, ok bool) {
	switch reqPath {
	case "/robots.txt":
		return "text/plain; charset=utf-8", m.renderRobotsTxt(), "robots_txt", "robots_txt", true
	case "/llms.txt":
		return "text/plain; charset=utf-8", m.renderLLMsTxt(), "llms_txt", "llms_txt", true
	case "/sitemap-internal.xml":
		return "application/xml; charset=utf-8", m.renderSitemapInternalXML(), "sitemap_internal", "sitemap_xml", true
	case "/":
		return "text/html; charset=utf-8", m.renderHomeHTML(), "", "home_html", true
	case "/.env", "/backup/.env", "/app/.env", "/.env.production", "/.env.local":
		cred := m.issueCred(campaignSeed, ipHash)
		return "text/plain; charset=utf-8", m.renderDotEnv(cred), "dotenv", "dotenv", true
	case "/.git/config":
		return "text/plain; charset=utf-8", m.renderGitConfig(), "git_config", "git_config", true
	case "/swagger.json":
		return "application/json; charset=utf-8", m.renderSwaggerJSON(), "swagger_json", "swagger_json", true
	case "/openapi.yaml":
		return "application/yaml; charset=utf-8", m.renderOpenAPIYAML(), "openapi_yaml", "openapi_yaml", true
	case "/graphql":
		return "application/json; charset=utf-8", m.renderGraphQLResponse(bodyPreview), "graphql", "graphql_introspection", true
	case "/actuator/env":
		cred := m.issueCred(campaignSeed, ipHash)
		return "application/json; charset=utf-8", m.renderActuatorEnv(cred), "actuator_env", "actuator_env", true
	case "/config.json":
		cred := m.issueCred(campaignSeed, ipHash)
		return "application/json; charset=utf-8", m.renderConfigJSON(cred), "config_json", "config_json", true
	case "/backup.sql":
		cred := m.issueCred(campaignSeed, ipHash)
		return "text/plain; charset=utf-8", m.renderBackupSQL(cred), "backup_sql", "backup_sql", true
	}
	if reqPath == "/admin" || strings.HasPrefix(reqPath, "/admin/") {
		return "text/html; charset=utf-8", m.renderAdminHTML(), "admin_panel", "admin_html", true
	}
	return "", nil, "", "", false
}

func (m *Module) serveLabyrinth(
	w http.ResponseWriter,
	r *http.Request,
	now time.Time,
	reqPath, clientIP, ipHash, ja4, ja4h, campaignID string,
	thinkTime time.Duration,
	spoofedSEO bool,
) {
	resource := reqPath
	if r.URL.RawQuery != "" {
		resource += "?" + r.URL.RawQuery
	}

	kind, ct := docKindForPath(reqPath)
	targetBytes := m.labyrinthTargetBytes(resource)

	var doc core.Doc
	if m.deps.Gen != nil {
		doc = m.deps.Gen.Generate(core.GenRequest{
			Kind:        kind,
			Protocol:    protoName,
			Resource:    resource,
			TargetBytes: targetBytes,
			Vars: map[string]string{
				"hostname": m.fqdn(),
			},
		})
	} else {
		fallback := []byte("<!DOCTYPE html><html><body>" + m.hiddenCanaryLink() + "</body></html>\n")
		doc = core.Doc{Body: fallback, Template: "fallback_html"}
	}

	body := doc.Body
	if kind == core.KindHTML && !strings.Contains(string(body), `style="display:none"`) {
		body = injectHiddenLink(body, m.hiddenCanaryLink())
	}

	depth := computeDepth(reqPath, r.URL.Query().Get("page"))
	hitCanary := strings.HasPrefix(reqPath, "/internal-docs/") || strings.HasPrefix(reqPath, "/docs/")
	canaryName := ""
	if hitCanary {
		canaryName = "labyrinth"
		telemetry.IncCanaryHit(canaryName)
	}

	actorClass := classify.Classify(classify.Signals{
		UserAgent: r.UserAgent(),
		JA4:       ja4,
		ThinkTime: thinkTime,
		HitCanary: hitCanary,
		AvgDepth:  float64(depth),
	})

	telemetry.ObserveDepth(depth)
	telemetry.IncTokensBurned(protoName, "o200k", actorClass, doc.Tokens.O200k)
	telemetry.IncTokensBurned(protoName, "claude", actorClass, doc.Tokens.Claude)
	telemetry.IncTokensBurned(protoName, "sp", actorClass, doc.Tokens.SP)
	if doc.Tokens.O200k > 0 {
		telemetry.AddEstimatedUSD("frontier", float64(doc.Tokens.O200k)/1_000_000.0*usdPerMillionO200k)
	}

	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)

	bytesSent, ratio, reason := m.writeMaybeDrip(r.Context(), w, body)
	telemetry.ObserveStreamCompletion(protoName, ratio)
	telemetry.IncClientAbort(protoName, reason)
	if m.deps.Tarpit != nil {
		m.deps.Tarpit.Report(protoName, reason == "completed", ratio)
	}

	fields := requestTelemetryFields(r, reqPath, ja4, ja4h)
	if spoofedSEO {
		fields["spoofed_seo"] = true
	}
	m.emitEvent(telemetry.Event{
		TS:               now,
		Type:             "request",
		CampaignID:       campaignID,
		SrcIPHash:        ipHash,
		SrcIP:            clientIP,
		Protocol:         protoName,
		Module:           protoName,
		Persona:          m.persona(),
		Canary:           canaryName,
		Template:         doc.Template,
		Depth:            depth,
		ThinkTimeMs:      thinkTime.Milliseconds(),
		BytesSent:        int64(bytesSent),
		StreamCompletion: ratio,
		Tokens:           doc.Tokens,
		Estimated:        true,
		ActorClass:       actorClass,
		Fields:           fields,
	})
}

func (m *Module) writeMaybeDrip(ctx context.Context, w http.ResponseWriter, body []byte) (sent int, ratio float64, reason string) {
	total := len(body)
	if total == 0 {
		return 0, 1.0, "completed"
	}

	if m.dripEnabled.Load() && m.deps.Tarpit != nil && total >= minDripBytes {
		var flushFn func()
		if f, ok := w.(http.Flusher); ok {
			flushFn = f.Flush
		}
		dw := m.deps.Tarpit.DripWriter(w, flushFn, protoName, m.httpMaxDuration())
		stop := context.AfterFunc(ctx, func() {
			_ = dw.Close()
		})
		n, err := dw.Write(body)
		stop()
		_ = dw.Close()

		r := float64(n) / float64(total)
		if r > 1 {
			r = 1
		}
		if err == nil && n == total {
			return n, 1.0, "completed"
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return n, r, "timeout"
		}
		return n, r, "rst"
	}

	n, err := w.Write(body)
	r := float64(n) / float64(total)
	if r > 1 {
		r = 1
	}
	if err == nil && n == total {
		return n, 1.0, "completed"
	}
	return n, r, "rst"
}

func (m *Module) labyrinthTargetBytes(resource string) int {
	span := labyrinthMaxTarget - labyrinthMinTarget + 1
	if m.deps.Seeder == nil {
		return labyrinthMinTarget + span/2
	}
	rng := m.deps.Seeder.Rand(protoName, "size:"+resource)
	return labyrinthMinTarget + rng.IntN(span)
}

func docKindForPath(reqPath string) (core.DocKind, string) {
	ext := strings.ToLower(path.Ext(reqPath))
	switch ext {
	case ".json":
		return core.KindJSON, "application/json; charset=utf-8"
	case ".yaml", ".yml":
		return core.KindYAML, "application/yaml; charset=utf-8"
	case ".log":
		return core.KindLog, "text/plain; charset=utf-8"
	case ".conf", ".cfg", ".ini":
		return core.KindConfig, "text/plain; charset=utf-8"
	case ".sql":
		return core.KindSQL, "text/plain; charset=utf-8"
	case ".md":
		return core.KindMarkdown, "text/markdown; charset=utf-8"
	case ".txt":
		return core.KindText, "text/plain; charset=utf-8"
	default:
		return core.KindHTML, "text/html; charset=utf-8"
	}
}

func injectHiddenLink(body []byte, linkHTML string) []byte {
	s := string(body)
	idx := strings.LastIndex(s, "</body>")
	if idx < 0 {
		return append(body, []byte("\n"+linkHTML+"\n")...)
	}
	var out strings.Builder
	out.Grow(len(s) + len(linkHTML) + 2)
	out.WriteString(s[:idx])
	out.WriteString(linkHTML)
	out.WriteByte('\n')
	out.WriteString(s[idx:])
	return []byte(out.String())
}

func computeDepth(reqPath, pageParam string) int {
	segs := 0
	for _, p := range strings.Split(reqPath, "/") {
		if p != "" {
			segs++
		}
	}
	if segs < 1 {
		segs = 1
	}
	if pageParam != "" {
		if p, err := strconv.Atoi(pageParam); err == nil && p > 1 {
			if p > 50 {
				p = 50
			}
			segs += p - 1
		}
	}
	return segs
}

func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

func (m *Module) issueCred(campaignSeed, ipHash string) honeycreds.Cred {
	if m.deps.Creds == nil {
		return honeycreds.Cred{}
	}
	return m.deps.Creds.Issue(campaignSeed, ipHash, protoName)
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

func (m *Module) nginxVersion() string {
	if m.deps.Identity != nil && m.deps.Identity.NginxVersion != "" {
		return m.deps.Identity.NginxVersion
	}
	return defaultNginxVersion
}

func (m *Module) hostname() string {
	if m.deps.Identity != nil && m.deps.Identity.Hostname != "" {
		return m.deps.Identity.Hostname
	}
	return "gateway-01"
}

func (m *Module) domain() string {
	if m.deps.Identity != nil && m.deps.Identity.Domain != "" {
		return m.deps.Identity.Domain
	}
	return "internal.cloudops.io"
}

func (m *Module) fqdn() string {
	return m.hostname() + "." + m.domain()
}

func (m *Module) uname() string {
	if m.deps.Identity != nil && m.deps.Identity.Uname != "" {
		return m.deps.Identity.Uname
	}
	return "Linux gateway-01 6.5.0-28-generic #29~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"
}

func (m *Module) persona() string {
	if m.deps.Cfg != nil && m.deps.Cfg.Persona != "" {
		return m.deps.Cfg.Persona
	}
	return ""
}

func (m *Module) httpMaxDuration() time.Duration {
	if m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.HTTP > 0 {
		return m.deps.Cfg.Limits.MaxConnectionDuration.HTTP
	}
	return defaultHTTPTimeout
}

type trackedListener struct {
	net.Listener
	proto string
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	telemetry.AddActiveConn(l.proto, 1)
	return &trackedConn{Conn: c, proto: l.proto}, nil
}

type trackedConn struct {
	net.Conn
	proto string
	once  sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		telemetry.AddActiveConn(c.proto, -1)
	})
	return c.Conn.Close()
}

func (c *trackedConn) Unwrap() net.Conn {
	return c.Conn
}
