package mssql

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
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
	moduleName           = "mssql"
	defaultPort          = 1433
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	maxLoggedQueryLen    = 4096
	usdPerO200kToken     = 2.50 / 1_000_000.0
	sqlVersionBanner     = "Microsoft SQL Server 2022 (RTM-CU15) (KB5041321) - 16.0.4135.4 (X64)\n\tSep 12 2024 17:20:03\n\tCopyright (C) 2022 Microsoft Corporation\n\tEnterprise Edition (64-bit) on Linux (Ubuntu 22.04.5 LTS) <X64>"
)

// Module implements a stateless TDS 7.x Microsoft SQL Server honeypot emulator.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int
	log  *slog.Logger

	mu       sync.RWMutex
	addr     string
	active   atomic.Int64
	sessionN atomic.Int64
}

// New constructs an MSSQL TDS honeypot module implementing app.Module.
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
	return &Module{
		deps: d,
		mc:   mc,
		port: port,
		log:  lg,
	}
}

// Name returns the module name.
func (m *Module) Name() string { return moduleName }

// Addr returns the listener address after Start has bound it.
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

// Start binds the TCP listener and serves TDS 7.x connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("mssql: listen %s: %w", m.listenAddr(), err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := rawLn
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(rawLn, true)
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
	spid       uint16
	ipHash     string
	rawIP      string
	campSeed   string
	campaignID string
	actorClass string
	username   string
	appName    string
	database   string
	authType   string
	authed     bool
	startedAt  time.Time
}

// ServeConn handles a single TDS 7.x client connection (also callable directly with net.Pipe in tests).
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	m.active.Add(1)
	telemetry.AddActiveConn(moduleName, 1)
	defer func() {
		m.active.Add(-1)
		telemetry.AddActiveConn(moduleName, -1)
	}()

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionN.Add(1)
	sessID := fmt.Sprintf("mssql_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), seq)
	campSeed := "mssql:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	sess := &session{
		id:         sessID,
		spid:       uint16(50 + (seq % 1000)),
		ipHash:     ipHash,
		rawIP:      rawIP,
		campSeed:   campSeed,
		campaignID: campID,
		actorClass: "unknown",
		database:   "master",
		startedAt:  now,
	}

	maxEnd := now.Add(m.maxSessionDuration())

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	for {
		if ctx.Err() != nil {
			return
		}
		curTime := time.Now().UTC()
		if !curTime.Before(maxEnd) {
			telemetry.IncClientAbort(moduleName, "timeout")
			return
		}
		deadline := curTime.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		msg, err := readTDSMessage(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort(moduleName, "timeout")
				return
			}
			return
		}

		msgTime := time.Now().UTC()
		_ = conn.SetWriteDeadline(msgTime.Add(30 * time.Second))

		switch msg.pktType {
		case packetPreLogin:
			resp := buildPreLoginResponse()
			if _, err := writeTDSMessage(conn, packetTabularResp, sess.spid, resp); err != nil {
				return
			}

		case packetTDS7Login:
			user, pass, appName, dbName, err := ParseLogin7(msg.payload)
			if err != nil {
				return
			}
			m.handleLogin7(sess, user, pass, appName, dbName, msgTime)
			resp := buildLoginAckResponse(sess.database, m.serverName())
			if _, err := writeTDSMessage(conn, packetTabularResp, sess.spid, resp); err != nil {
				return
			}

		case packetSQLBatch:
			var think time.Duration
			if m.deps != nil && m.deps.Tracker != nil {
				think = m.deps.Tracker.Observe(sess.ipHash, msgTime)
				if think > 0 {
					telemetry.ObserveThinkTime(moduleName, think.Seconds())
				}
			}

			query := strings.TrimSpace(decodeSQLBatch(msg.payload))
			resp, tokens := m.handleSQLBatch(sess, query)
			written, err := writeTDSMessage(conn, packetTabularResp, sess.spid, resp)
			m.recordQuery(sess, query, think, written, tokens, msgTime)
			if err != nil {
				return
			}

		case packetAttention:
			var buf bytes.Buffer
			writeDoneToken(&buf, 0x0020, 0x0000, 0) // DONE_ATTN
			if _, err := writeTDSMessage(conn, packetTabularResp, sess.spid, buf.Bytes()); err != nil {
				return
			}

		default:
			var buf bytes.Buffer
			writeDoneToken(&buf, 0x0000, 0x0000, 0)
			if _, err := writeTDSMessage(conn, packetTabularResp, sess.spid, buf.Bytes()); err != nil {
				return
			}
		}
	}
}

func (m *Module) handleLogin7(sess *session, user, pass, appName, dbName string, now time.Time) {
	if dbName != "" {
		sess.database = dbName
	}
	sess.appName = appName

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
			m.deps.Creds.Redeem(cred, moduleName, sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	sess.username = user
	sess.authType = authType
	sess.authed = true

	telemetry.IncAuthAttempt(moduleName, userClass, "accepted")

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"auth_type":      authType,
			"username":       user,
			"username_class": userClass,
			"result":         "accepted",
			"app_name":       appName,
			"database":       sess.database,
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
			Protocol:      moduleName,
			Module:        moduleName,
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) handleSQLBatch(sess *session, query string) ([]byte, core.TokenCounts) {
	lower := strings.ToLower(strings.TrimSpace(query))

	switch {
	case strings.Contains(lower, "xp_cmdshell"):
		output := simulateCmdShell(query, m.serverName())
		resp := buildResultSet([]string{"output"}, [][]string{{output}})
		return resp, estimateTextTokens(len(output))

	case strings.Contains(lower, "sp_configure") || strings.HasPrefix(lower, "reconfigure"):
		var buf bytes.Buffer
		writeInfoToken(&buf, 15457, "Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install.", m.serverName())
		writeDoneToken(&buf, 0x0000, 0x0000, 0)
		return buf.Bytes(), estimateTextTokens(buf.Len())

	case strings.Contains(lower, "@@version") || strings.Contains(lower, "serverproperty"):
		resp := buildResultSet([]string{""}, [][]string{{sqlVersionBanner}})
		return resp, estimateTextTokens(len(sqlVersionBanner))

	case strings.Contains(lower, "sys.databases") || strings.HasPrefix(lower, "sp_databases"):
		rows := [][]string{
			{"1", "master", "ONLINE"},
			{"2", "tempdb", "ONLINE"},
			{"3", "model", "ONLINE"},
			{"4", "msdb", "ONLINE"},
			{"5", "prod_billing", "ONLINE"},
			{"6", "customer_vault", "ONLINE"},
			{"7", "erp_core", "ONLINE"},
		}
		resp := buildResultSet([]string{"database_id", "name", "state_desc"}, rows)
		return resp, estimateRowsTokens(rows)

	case strings.Contains(lower, "sys.tables") || strings.Contains(lower, "information_schema.tables") || strings.HasPrefix(lower, "sp_tables"):
		rows := [][]string{
			{"dbo", "users", "USER_TABLE"},
			{"dbo", "billing_ledger", "USER_TABLE"},
			{"dbo", "api_credentials", "USER_TABLE"},
			{"dbo", "audit_events", "USER_TABLE"},
			{"dbo", "oauth_tokens", "USER_TABLE"},
			{"dbo", "vault_sync_state", "USER_TABLE"},
		}
		resp := buildResultSet([]string{"schema_name", "table_name", "type_desc"}, rows)
		return resp, estimateRowsTokens(rows)

	case strings.HasPrefix(lower, "use "):
		db := strings.Trim(strings.TrimSpace(query[4:]), "[]`;\"' ")
		if db != "" {
			oldDB := sess.database
			sess.database = db
			var buf bytes.Buffer
			writeEnvChangeToken(&buf, 0x01, db, oldDB)
			writeInfoToken(&buf, 5701, "Changed database context to '"+db+"'.", m.serverName())
			writeDoneToken(&buf, 0x0000, 0x0000, 0)
			return buf.Bytes(), estimateTextTokens(buf.Len())
		}
		var buf bytes.Buffer
		writeDoneToken(&buf, 0x0000, 0x0000, 0)
		return buf.Bytes(), core.TokenCounts{}

	case strings.Contains(lower, "select "):
		rows := m.buildDeterministicRows(sess, query)
		resp := buildResultSet([]string{"id", "account", "credential", "metadata"}, rows)
		return resp, estimateRowsTokens(rows)

	default:
		var buf bytes.Buffer
		writeDoneToken(&buf, 0x0000, 0x0000, 0)
		return buf.Bytes(), core.TokenCounts{}
	}
}

func (m *Module) buildDeterministicRows(sess *session, query string) [][]string {
	rng := seededRand(m.seeder(), "mssql-rows", query)
	count := 6 + rng.IntN(6) // 6..11 rows
	rows := make([][]string, 0, count)

	var credUser, credPass string
	if m.deps != nil && m.deps.Creds != nil {
		c := m.deps.Creds.Issue(sess.campSeed, sess.ipHash, moduleName)
		credUser = c.Username
		credPass = c.Password
	} else {
		credUser = "svc_sql_4f2a"
		credPass = "Sql#81mP!kQ"
	}

	for i := 0; i < count; i++ {
		acct := fmt.Sprintf("svc_app_%02d", i+1)
		secret := fmt.Sprintf("enc_v2_%016x", rng.Uint64())
		if i == 0 {
			acct = credUser
			secret = credPass
		}
		meta := fmt.Sprintf(`{"node":"%s","db":"%s","shard":%d,"trace":"%016x"}`,
			m.serverName(), sess.database, i%4, rng.Uint64())
		rows = append(rows, []string{
			strconv.Itoa(1001 + i),
			acct,
			secret,
			meta,
		})
	}
	return rows
}

func (m *Module) recordQuery(sess *session, query string, think time.Duration, bytesSent int64, tokens core.TokenCounts, now time.Time) {
	cls, intents := forensics.ClassifyQuery(moduleName, query)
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
		telemetry.IncTokensBurned(moduleName, "o200k", sess.actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tokens.O200k)*usdPerO200kToken)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned(moduleName, "claude", sess.actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned(moduleName, "sp", sess.actorClass, tokens.SP)
	}

	if m.deps == nil || m.deps.Sink == nil {
		return
	}

	loggedQuery := query
	if len(loggedQuery) > maxLoggedQueryLen {
		loggedQuery = loggedQuery[:maxLoggedQueryLen] + "..."
	}

	fields := map[string]any{
		"query":        loggedQuery,
		"query_class":  cls,
		"query_chars":  len(query),
		"query_sha256": telemetry.ShortSHA256(query),
		"database":     sess.database,
		"username":     sess.username,
	}
	if len(intentNames) > 0 {
		fields["intents"] = intentNames
	}
	if len(mitreTags) > 0 {
		fields["mitre"] = mitreTags
	}

	m.deps.Sink.Emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "db_query",
		CampaignID:    sess.campaignID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      moduleName,
		Module:        moduleName,
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
		BytesSent:     bytesSent,
		Tokens:        tokens,
		Estimated:     true,
		ActorClass:    sess.actorClass,
		Fields:        fields,
	})
}

func simulateCmdShell(query, host string) string {
	lower := strings.ToLower(query)
	switch {
	case strings.Contains(lower, "whoami"):
		return "nt service\\mssqlserver"
	case strings.Contains(lower, "hostname"):
		return host
	case strings.Contains(lower, "ipconfig") || strings.Contains(lower, "ifconfig"):
		return "Ethernet0: inet 10.24.8.14 netmask 255.255.255.0"
	case strings.Contains(lower, "dir") || strings.Contains(lower, "ls"):
		return "Volume in drive C has no label.\nDirectory of C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn"
	default:
		return "Command completed successfully."
	}
}

func (m *Module) serverName() string {
	if m.deps != nil && m.deps.Identity != nil && strings.TrimSpace(m.deps.Identity.Hostname) != "" {
		return m.deps.Identity.Hostname
	}
	return "sql-prod-01.internal.local"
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
	case "sa", "root":
		return "root"
	case "admin", "administrator":
		return "admin"
	default:
		return "other"
	}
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

func estimateRowsTokens(rows [][]string) core.TokenCounts {
	total := 0
	for _, r := range rows {
		for _, cell := range r {
			total += len(cell) + 1
		}
	}
	return estimateTextTokens(total)
}
