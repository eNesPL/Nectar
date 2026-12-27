package mysql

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
	"unicode/utf8"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	defaultPort          = 3306
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	maxLoggedQueryBytes  = 4096
	usdPerO200kToken     = 2.50 / 1_000_000.0
)

// Character sets matching internal/honeycreds password derivation for scramble verification.
const (
	hcUpperChars   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	hcLowerChars   = "abcdefghijkmnopqrstuvwxyz"
	hcDigitChars   = "0123456789"
	hcSpecialChars = "#!@$%*-_"
)

// Module implements a stateless MySQL/MariaDB Wire Protocol (v10) honeypot emulator.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu       sync.RWMutex
	addr     string
	connSeq  atomic.Uint32
	sessionN atomic.Int64
}

// New constructs a MySQL emulator module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 {
		port = defaultPort
	}
	return &Module{
		deps: d,
		mc:   mc,
		port: port,
	}
}

// Name returns the module name.
func (m *Module) Name() string { return "mysql" }

// Addr returns the bound listener address after Start has bound it.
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

func (m *Module) creds() *honeycreds.Manager {
	if m.deps != nil {
		return m.deps.Creds
	}
	return nil
}

// Start binds the TCP listener and serves MySQL connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("mysql: listen %s: %w", m.listenAddr(), err)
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
	connID     uint32
	ipHash     string
	rawIP      string
	campSeed   string
	campaignID string
	actorClass string
	username   string
	db         string
	authType   string
	startedAt  time.Time
}

// ServeConn handles a single MySQL client connection.
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	telemetry.AddActiveConn("mysql", 1)
	defer telemetry.AddActiveConn("mysql", -1)

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	connID := m.connSeq.Add(1)
	sessSeq := m.sessionN.Add(1)
	sessID := fmt.Sprintf("mysql_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), sessSeq)
	campSeed := "mysql:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	sess := &session{
		id:         sessID,
		connID:     connID,
		ipHash:     ipHash,
		rawIP:      rawIP,
		campSeed:   campSeed,
		campaignID: campID,
		actorClass: "unknown",
		username:   "root",
		db:         "prod_billing",
		startedAt:  now,
	}

	maxEnd := now.Add(m.maxSessionDuration())
	br := bufio.NewReaderSize(conn, 8192)
	pw := newPacketWriter(conn)

	// Unblock Read/Write immediately when ctx is cancelled.
	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	// 1. Send Initial Handshake Packet (seq = 0).
	scramble := generateScramble()
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	pw.writePacket(0, buildInitialHandshake(connID, scramble))
	if err := pw.flush(); err != nil {
		return
	}

	// 2. Read HandshakeResponse41 (seq = 1).
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	_, hsPayload, err := readPacket(br)
	if err != nil {
		return
	}
	username, database, authResp, err := ParseHandshakeResponse(hsPayload)
	if err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		pw.writeERR(2, 1043, "08S01", "Bad handshake")
		_ = pw.flush()
		return
	}
	if database != "" {
		sess.db = database
	}

	// 3. Authenticate (accept-any + honey-cred correlation) and send OK_Packet (seq = 2).
	m.handleAuth(sess, username, authResp, scramble[:], time.Now().UTC())
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	pw.writeOK(2, 0, 0)
	if err := pw.flush(); err != nil {
		return
	}

	// 4. Command loop.
	for {
		if ctx.Err() != nil {
			return
		}
		curTime := time.Now().UTC()
		if !curTime.Before(maxEnd) {
			telemetry.IncClientAbort("mysql", "timeout")
			return
		}
		deadline := curTime.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		_, payload, err := readPacket(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort("mysql", "timeout")
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			pw.writeERR(1, 1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes")
			_ = pw.flush()
			return
		}
		if len(payload) == 0 {
			continue
		}

		cmdByte := payload[0]
		cmdArgs := payload[1:]
		cmdTime := time.Now().UTC()

		think := time.Duration(0)
		if m.deps != nil && m.deps.Tracker != nil {
			think = m.deps.Tracker.Observe(sess.ipHash, cmdTime)
			if think > 0 {
				telemetry.ObserveThinkTime("mysql", think.Seconds())
			}
		}

		pw.resetCount()
		_ = conn.SetWriteDeadline(cmdTime.Add(30 * time.Second))

		switch cmdByte {
		case comQuit:
			return

		case comPing:
			pw.writeOK(1, 0, 0)
			if err := pw.flush(); err != nil {
				return
			}

		case comInitDB:
			dbName := strings.TrimSpace(string(cmdArgs))
			if dbName != "" {
				sess.db = dbName
			}
			pw.writeOK(1, 0, 0)
			if err := pw.flush(); err != nil {
				return
			}
			m.recordQuery(sess, "USE "+dbName, think, pw.count(), core.TokenCounts{}, cmdTime)

		case comFieldList:
			pw.writeEOF(1)
			if err := pw.flush(); err != nil {
				return
			}

		case comStatistics:
			stats := []byte("Uptime: 1482910  Threads: 7  Questions: 94128  Slow queries: 0  Opens: 412  Flush tables: 3  Open tables: 256  Queries per second avg: 0.063")
			pw.writePacket(1, stats)
			if err := pw.flush(); err != nil {
				return
			}

		case comQuery:
			query := strings.TrimSpace(string(cmdArgs))
			res := executeQuery(sess, query, m.seeder(), m.creds())
			if res.isOK {
				pw.writeOK(1, res.affectedRows, 0)
			} else {
				pw.writeResultSet(res.schema, res.table, res.cols, res.rows)
			}
			if err := pw.flush(); err != nil {
				return
			}
			tokens := estimateTextTokens(res.byteEstimate())
			m.recordQuery(sess, query, think, pw.count(), tokens, cmdTime)

		default:
			pw.writeOK(1, 0, 0)
			if err := pw.flush(); err != nil {
				return
			}
		}
	}
}

func (m *Module) handleAuth(sess *session, user string, authResp, scramble []byte, now time.Time) {
	var (
		cred    honeycreds.Cred
		matched bool
	)

	if m.deps != nil && m.deps.Creds != nil {
		// 1. Cleartext password check (e.g., tests or mysql_clear_password clients).
		if len(authResp) > 0 {
			rawPass := strings.TrimRight(string(authResp), "\x00")
			if rawPass != "" {
				if user != "" {
					cred, matched = m.deps.Creds.Verify(user, rawPass)
				}
				if !matched {
					cred, matched = m.deps.Creds.LookupByPassword(rawPass)
				}
			}
		}

		// 2. mysql_native_password scramble verification against derived honey-cred password.
		if !matched && user != "" && len(authResp) == 20 && m.deps.Seeder != nil {
			candPass := deriveHoneyPassword(m.deps.Seeder.MAC("credpw", user))
			if verifyNativePassword(authResp, scramble, candPass) {
				cred, matched = m.deps.Creds.Verify(user, candPass)
			}
			if !matched && m.deps.Seeder.HasPrevious() {
				if prevMAC := m.deps.Seeder.MACPrevious("credpw", user); len(prevMAC) >= 11 {
					prevPass := deriveHoneyPassword(prevMAC)
					if verifyNativePassword(authResp, scramble, prevPass) {
						cred, matched = m.deps.Creds.Verify(user, prevPass)
					}
				}
			}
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
			m.deps.Creds.Redeem(cred, "mysql", sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	if user != "" {
		sess.username = user
	}
	sess.authType = authType

	telemetry.IncAuthAttempt("mysql", userClass, "accepted")

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"auth_type":      authType,
			"username":       sess.username,
			"username_class": userClass,
			"database":       sess.db,
			"result":         "accepted",
		}
		if m.maskPasswords() {
			sum := sha256.Sum256(authResp)
			fields["password_masked"] = true
			fields["password_len"] = len(authResp)
			fields["password_sha256"] = hex.EncodeToString(sum[:8])
		} else {
			if len(authResp) > 0 && isPrintableUTF8(authResp) {
				fields["password"] = strings.TrimRight(string(authResp), "\x00")
			} else if len(authResp) > 0 {
				fields["auth_response_hex"] = hex.EncodeToString(authResp)
			} else {
				fields["password"] = ""
			}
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
			Protocol:      "mysql",
			Module:        "mysql",
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) recordQuery(sess *session, query string, think time.Duration, bytesSent int64, tokens core.TokenCounts, now time.Time) {
	cls, intents := forensics.ClassifyQuery("mysql", query)
	sqlmapHit := reSQLMapPattern.MatchString(query)

	telemetry.IncDBQuery("mysql", cls)

	intentNames := make([]string, 0, len(intents)+1)
	mitreTags := make([]string, 0, len(intents)+1)
	for _, it := range intents {
		telemetry.IncIntent(it.Name, it.MITRE)
		intentNames = append(intentNames, it.Name)
		if it.MITRE != "" {
			mitreTags = append(mitreTags, it.MITRE)
		}
	}
	if sqlmapHit {
		telemetry.IncIntent("sqlmap_probe", "T1190")
		intentNames = append(intentNames, "sqlmap_probe")
		mitreTags = append(mitreTags, "T1190")
	}

	if tokens.O200k > 0 {
		telemetry.IncTokensBurned("mysql", "o200k", sess.actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tokens.O200k)*usdPerO200kToken)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned("mysql", "claude", sess.actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned("mysql", "sp", sess.actorClass, tokens.SP)
	}

	if m.deps == nil || m.deps.Sink == nil {
		return
	}

	loggedQuery := query
	if len(loggedQuery) > maxLoggedQueryBytes {
		loggedQuery = loggedQuery[:maxLoggedQueryBytes] + "..."
	}

	fields := map[string]any{
		"database":     sess.db,
		"username":     sess.username,
		"query_class":  cls,
		"query":        loggedQuery,
		"query_chars":  len(query),
		"query_sha256": telemetry.ShortSHA256(query),
	}
	if sqlmapHit {
		fields["sqlmap_detected"] = true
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
		Protocol:      "mysql",
		Module:        "mysql",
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
	case "admin":
		return "admin"
	default:
		return "other"
	}
}

func deriveHoneyPassword(mac []byte) string {
	if len(mac) < 11 {
		return ""
	}
	out := make([]byte, 11)
	out[0] = hcUpperChars[int(mac[0])%len(hcUpperChars)]
	out[1] = hcLowerChars[int(mac[1])%len(hcLowerChars)]
	out[2] = hcLowerChars[int(mac[2])%len(hcLowerChars)]
	out[3] = hcSpecialChars[int(mac[3])%len(hcSpecialChars)]
	out[4] = hcDigitChars[int(mac[4])%len(hcDigitChars)]
	out[5] = hcDigitChars[int(mac[5])%len(hcDigitChars)]
	out[6] = hcLowerChars[int(mac[6])%len(hcLowerChars)]
	out[7] = hcUpperChars[int(mac[7])%len(hcUpperChars)]
	out[8] = hcSpecialChars[int(mac[8])%len(hcSpecialChars)]
	out[9] = hcLowerChars[int(mac[9])%len(hcLowerChars)]
	out[10] = hcUpperChars[int(mac[10])%len(hcUpperChars)]
	return string(out)
}

func isPrintableUTF8(b []byte) bool {
	trimmed := strings.TrimRight(string(b), "\x00")
	if !utf8.ValidString(trimmed) {
		return false
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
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
