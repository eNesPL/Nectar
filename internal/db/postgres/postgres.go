package postgres

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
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
)

const (
	defaultPort          = 5432
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	maxLoggedQueryBytes  = 4096
	maxPreparedStmts     = 64
	usdPerO200kToken     = 2.50 / 1_000_000.0
)

// Module implements a stateless PostgreSQL Wire Protocol v3 honeypot emulator.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu       sync.RWMutex
	addr     string
	active   atomic.Int64
	nextPID  atomic.Int32
	sessionN atomic.Int64
}

// New constructs a PostgreSQL Wire v3 emulator module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 {
		port = defaultPort
	}
	m := &Module{
		deps: d,
		mc:   mc,
		port: port,
	}
	m.nextPID.Store(14000)
	return m
}

// Name returns the module name ("postgres").
func (m *Module) Name() string { return "postgres" }

// Addr returns the bound listener address after Start binds the socket.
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

func (m *Module) maxSessionDuration() time.Duration {
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.SSH > 0 {
		return m.deps.Cfg.Limits.MaxConnectionDuration.SSH
	}
	return defaultMaxSessionDur
}

func (m *Module) maskPasswords() bool {
	return m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Privacy.MaskPasswords
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

func (m *Module) seeder() *core.Seeder {
	if m.deps != nil {
		return m.deps.Seeder
	}
	return nil
}

// Start binds the TCP listener, wraps it with connection limits, and serves clients until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("postgres: listen %s: %w", m.listenAddr(), err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := rawLn
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(rawLn, false)
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	defer func() {
		close(stopDone)
		_ = ln.Close()
		wg.Wait()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			m.ServeConn(ctx, c)
		}(conn)
	}
}

type session struct {
	id         string
	pid        int32
	secretKey  int32
	ipHash     string
	rawIP      string
	campSeed   string
	campaignID string
	actorClass string
	username   string
	database   string
	appName    string
	authType   string
	prepared   map[string]string
	portals    map[string]string
	startedAt  time.Time
}

// ServeConn handles a single PostgreSQL Wire Protocol v3 client connection.
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	m.active.Add(1)
	telemetry.AddActiveConn("postgres", 1)
	defer func() {
		m.active.Add(-1)
		telemetry.AddActiveConn("postgres", -1)
	}()

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	pid := m.nextPID.Add(1)
	sessSeq := m.sessionN.Add(1)
	sessID := fmt.Sprintf("pg_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), sessSeq)
	campSeed := "postgres:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	sess := &session{
		id:         sessID,
		pid:        pid,
		secretKey:  int32(0x5a3c0000 | (sessSeq & 0xffff)),
		ipHash:     ipHash,
		rawIP:      rawIP,
		campSeed:   campSeed,
		campaignID: campID,
		actorClass: "unknown",
		username:   "postgres",
		database:   "prod_core",
		prepared:   make(map[string]string),
		portals:    make(map[string]string),
		startedAt:  now,
	}

	maxEnd := now.Add(m.maxSessionDuration())
	br := bufio.NewReaderSize(conn, 8192)
	bw := newPGWriter(conn)

	// Unblock reads immediately when context is cancelled.
	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	// Phase 1: StartupMessage (with optional preceding SSLRequest).
	_ = conn.SetReadDeadline(now.Add(30 * time.Second))
	params, sslReq, err := ParseStartup(br)
	if err != nil {
		return
	}
	if sslReq {
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		bw.writeSSLReject()
		if err := bw.flush(); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		params, sslReq, err = ParseStartup(br)
		if err != nil || sslReq {
			return
		}
	}

	if u := strings.TrimSpace(params["user"]); u != "" {
		sess.username = u
	}
	if db := strings.TrimSpace(params["database"]); db != "" {
		sess.database = db
	}
	sess.appName = strings.TrimSpace(params["application_name"])

	// Phase 2: Cleartext Password Authentication.
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	bw.writeAuthCleartext()
	if err := bw.flush(); err != nil {
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	msgType, payload, err := readMessage(br, MaxStartupBytes)
	if err != nil {
		return
	}
	if msgType == 'X' {
		return
	}
	if msgType != 'p' {
		bw.writeErrorResponse("08P01", "expected password response message", "")
		_ = bw.flush()
		return
	}
	password, _ := readCString(payload)

	m.handleAuth(sess, sess.username, password, time.Now().UTC())

	// Send post-auth handshake messages.
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	bw.writeAuthOK()
	bw.writeParamStatus("server_version", pgServerVersion)
	bw.writeParamStatus("server_encoding", "UTF8")
	bw.writeParamStatus("client_encoding", "UTF8")
	bw.writeParamStatus("DateStyle", "ISO, MDY")
	bw.writeParamStatus("TimeZone", "UTC")
	bw.writeParamStatus("standard_conforming_strings", "on")
	bw.writeParamStatus("integer_datetimes", "on")
	bw.writeParamStatus("is_superuser", "on")
	bw.writeParamStatus("session_authorization", sess.username)
	bw.writeBackendKeyData(sess.pid, sess.secretKey)
	bw.writeReadyForQuery('I')
	if err := bw.flush(); err != nil {
		return
	}

	// Phase 3: Main Query Loop.
	for {
		if ctx.Err() != nil {
			return
		}
		curTime := time.Now().UTC()
		if !curTime.Before(maxEnd) {
			telemetry.IncClientAbort("postgres", "timeout")
			return
		}
		deadline := curTime.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		mType, mPayload, err := readMessage(br, MaxMessageBytes)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort("postgres", "timeout")
				return
			}
			bw.writeErrorResponse("08P01", err.Error(), "")
			_ = bw.flush()
			return
		}

		msgTime := time.Now().UTC()
		_ = conn.SetWriteDeadline(msgTime.Add(30 * time.Second))

		switch mType {
		case 'X': // Terminate
			return

		case 'Q': // Simple Query
			query, _ := readCString(mPayload)
			m.handleSimpleQuery(sess, query, bw, msgTime)
			if err := bw.flush(); err != nil {
				return
			}

		case 'P': // Parse (Extended Query)
			stmtName, rest := readCString(mPayload)
			query, _ := readCString(rest)
			if len(sess.prepared) < maxPreparedStmts || sess.prepared[stmtName] != "" {
				sess.prepared[stmtName] = query
			}
			bw.writeParseComplete()
			if err := bw.flush(); err != nil {
				return
			}

		case 'B': // Bind (Extended Query)
			portalName, rest := readCString(mPayload)
			stmtName, _ := readCString(rest)
			if len(sess.portals) < maxPreparedStmts || sess.portals[portalName] != "" {
				sess.portals[portalName] = stmtName
			}
			bw.writeBindComplete()
			if err := bw.flush(); err != nil {
				return
			}

		case 'D': // Describe (Extended Query)
			if len(mPayload) > 0 && mPayload[0] == 'S' {
				bw.writeParameterDescription()
			}
			bw.writeNoData()
			if err := bw.flush(); err != nil {
				return
			}

		case 'E': // Execute (Extended Query)
			portalName, _ := readCString(mPayload)
			stmtName := sess.portals[portalName]
			query := sess.prepared[stmtName]
			m.handleExtendedExecute(sess, query, bw, msgTime)
			if err := bw.flush(); err != nil {
				return
			}

		case 'C': // Close (Extended Query)
			if len(mPayload) > 1 {
				name, _ := readCString(mPayload[1:])
				if mPayload[0] == 'S' {
					delete(sess.prepared, name)
				} else if mPayload[0] == 'P' {
					delete(sess.portals, name)
				}
			}
			bw.writeCloseComplete()
			if err := bw.flush(); err != nil {
				return
			}

		case 'H': // Flush
			if err := bw.flush(); err != nil {
				return
			}

		case 'S': // Sync
			bw.writeReadyForQuery('I')
			if err := bw.flush(); err != nil {
				return
			}

		default:
			bw.writeErrorResponse("08P01", fmt.Sprintf("unsupported frontend message type %q", mType), "")
			bw.writeReadyForQuery('I')
			if err := bw.flush(); err != nil {
				return
			}
		}
	}
}

func (m *Module) handleAuth(sess *session, user, pass string, now time.Time) {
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
			m.deps.Creds.Redeem(cred, "postgres", sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	sess.authType = authType
	telemetry.IncAuthAttempt("postgres", userClass, "accepted")

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"auth_type":      authType,
			"username":       user,
			"username_class": userClass,
			"database":       sess.database,
			"result":         "accepted",
		}
		if sess.appName != "" {
			fields["application_name"] = sess.appName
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
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "auth",
			CampaignID:    sess.campaignID,
			SessionID:     sess.id,
			SrcIPHash:     sess.ipHash,
			SrcIP:         sess.rawIP,
			Protocol:      "postgres",
			Module:        "postgres",
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) handleSimpleQuery(sess *session, query string, bw *pgWriter, now time.Time) {
	think := time.Duration(0)
	if m.deps != nil && m.deps.Tracker != nil {
		think = m.deps.Tracker.Observe(sess.ipHash, now)
		if think > 0 {
			telemetry.ObserveThinkTime("postgres", think.Seconds())
		}
	}

	bw.resetCount()
	res := m.executeQuery(sess, query)
	writeQueryResult(bw, res)
	bw.writeReadyForQuery('I')

	if !res.emptyQuery {
		tokens := estimateTextTokens(res.payloadSize)
		m.recordQuery(sess, query, len(res.rows), think, bw.count(), tokens, now)
	}
}

func (m *Module) handleExtendedExecute(sess *session, query string, bw *pgWriter, now time.Time) {
	think := time.Duration(0)
	if m.deps != nil && m.deps.Tracker != nil {
		think = m.deps.Tracker.Observe(sess.ipHash, now)
		if think > 0 {
			telemetry.ObserveThinkTime("postgres", think.Seconds())
		}
	}

	bw.resetCount()
	if strings.TrimSpace(query) == "" {
		bw.writeCommandComplete("SELECT 0")
		return
	}
	res := m.executeQuery(sess, query)
	writeQueryResult(bw, res)

	if !res.emptyQuery {
		tokens := estimateTextTokens(res.payloadSize)
		m.recordQuery(sess, query, len(res.rows), think, bw.count(), tokens, now)
	}
}

func writeQueryResult(bw *pgWriter, res queryResult) {
	if res.emptyQuery {
		bw.writeEmptyQueryResponse()
		return
	}
	if res.errMsg != "" {
		bw.writeErrorResponse(res.errCode, res.errMsg, res.errHint)
		return
	}
	if len(res.cols) > 0 {
		bw.writeRowDescription(res.cols)
		for _, row := range res.rows {
			bw.writeDataRow(row)
		}
	}
	tag := res.tag
	if tag == "" {
		tag = "SELECT 0"
	}
	bw.writeCommandComplete(tag)
}

func (m *Module) recordQuery(sess *session, query string, rowCount int, think time.Duration, bytesSent int64, tokens core.TokenCounts, now time.Time) {
	cls, intents := forensics.ClassifyQuery("postgres", query)
	telemetry.IncDBQuery("postgres", cls)

	intentNames := make([]string, 0, len(intents))
	for _, it := range intents {
		telemetry.IncIntent(it.Name, it.MITRE)
		intentNames = append(intentNames, it.Name)
	}

	if tokens.O200k > 0 {
		telemetry.IncTokensBurned("postgres", "o200k", sess.actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tokens.O200k)*usdPerO200kToken)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned("postgres", "claude", sess.actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned("postgres", "sp", sess.actorClass, tokens.SP)
	}

	if m.deps == nil || m.deps.Sink == nil {
		return
	}
	loggedQuery := strings.TrimSpace(query)
	if len(loggedQuery) > maxLoggedQueryBytes {
		loggedQuery = loggedQuery[:maxLoggedQueryBytes] + "..."
	}

	fields := map[string]any{
		"query_class":   cls,
		"query":         loggedQuery,
		"query_chars":   len(query),
		"query_sha256":  telemetry.ShortSHA256(query),
		"database":      sess.database,
		"username":      sess.username,
		"rows_returned": rowCount,
	}
	if len(intentNames) > 0 {
		fields["intents"] = intentNames
	}
	if len(intents) > 0 {
		mitreTags := make([]string, 0, len(intents))
		for _, it := range intents {
			if it.MITRE != "" {
				mitreTags = append(mitreTags, it.MITRE)
			}
		}
		if len(mitreTags) > 0 {
			fields["mitre"] = mitreTags
		}
	}

	m.deps.Sink.Emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "db_query",
		CampaignID:    sess.campaignID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "postgres",
		Module:        "postgres",
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
		BytesSent:     bytesSent,
		Tokens:        tokens,
		Estimated:     true,
		ActorClass:    sess.actorClass,
		Fields:        fields,
	})
}

func (m *Module) hashIP(ip string, now time.Time) string {
	if m.deps != nil && m.deps.Seeder != nil {
		return m.deps.Seeder.IPHash(ip, now)
	}
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:8])
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}

func classifyUsername(user string) string {
	switch strings.ToLower(strings.TrimSpace(user)) {
	case "root":
		return "root"
	case "admin", "postgres":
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
