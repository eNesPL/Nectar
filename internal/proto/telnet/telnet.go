package telnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/vfs"
)

const (
	defaultPort           = 2323
	defaultHostname       = "CoreSwitch-DC4"
	defaultMaxSessionDur  = 10 * time.Minute
	maxCastBytes          = 512 * 1024
	maxStoredCmdOutput    = 16 * 1024
	maxLoginAttempts      = 4
	usdPerO200kToken      = 2.50 / 1_000_000.0
	defaultTerminalWidth  = 80
	defaultTerminalHeight = 24
)

// Module implements a Telnet network device / router honeypot with VFS fallback.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu         sync.RWMutex
	addr       string
	sessionSeq atomic.Int64
}

// New constructs a Telnet module implementing app.Module.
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

// Name returns the module identifier.
func (m *Module) Name() string { return "telnet" }

// Addr returns the bound listener address in a thread-safe manner.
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

func (m *Module) hostname() string {
	if m.deps != nil && m.deps.Identity != nil && strings.TrimSpace(m.deps.Identity.Hostname) != "" {
		return strings.TrimSpace(m.deps.Identity.Hostname)
	}
	return defaultHostname
}

func (m *Module) fakeFailures() int {
	if m.mc.FakeFailuresBeforeAccept < 0 {
		return 0
	}
	return m.mc.FakeFailuresBeforeAccept
}

// Start binds the TCP listener, wraps it with connection limits, and serves Telnet connections
// until ctx is cancelled or a fatal listener error occurs.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("telnet: listen %s: %w", m.listenAddr(), err)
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

type telnetSession struct {
	mu sync.Mutex

	id            string
	hostname      string
	campSeed      string
	campaignID    string
	ipHash        string
	rawIP         string
	username      string
	password      string
	authType      string
	honeyCredID   string
	actorClass    string
	authed        bool
	hasCred       bool
	cred          honeycreds.Cred
	issuedCredSet bool
	issuedCred    honeycreds.Cred
	mode          routerMode

	startedAt   time.Time
	lastCmdAt   time.Time
	vfs         *vfs.Session
	castBuf     bytes.Buffer
	castRec     *forensics.CastRecorder
	cmds        []forensics.CommandRecord
	totalTokens core.TokenCounts
	estUSD      float64
}

func (s *telnetSession) ensureCastLocked() *forensics.CastRecorder {
	if s.castRec == nil {
		user := s.username
		if user == "" {
			user = "admin"
		}
		title := fmt.Sprintf("telnet:%s@%s", user, s.hostname)
		s.castRec = forensics.NewCastRecorder(&s.castBuf, defaultTerminalWidth, defaultTerminalHeight, title, maxCastBytes)
	}
	return s.castRec
}

// ServeConn handles a single incoming Telnet connection (exported for direct integration tests).
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	telemetry.AddActiveConn("telnet", 1)
	defer telemetry.AddActiveConn("telnet", -1)

	now := time.Now().UTC()
	connCtx, cancel := context.WithTimeout(ctx, m.maxSessionDuration())
	defer cancel()

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-connCtx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionSeq.Add(1)
	shortIP := ipHash
	if len(shortIP) > 8 {
		shortIP = shortIP[:8]
	}
	sessID := fmt.Sprintf("telnet_%s_%d_%d", shortIP, now.Unix(), seq)
	campSeed := "telnet:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	if m.deps != nil && m.deps.Tracker != nil {
		m.deps.Tracker.Observe(ipHash, now)
	}

	sess := &telnetSession{
		id:         sessID,
		hostname:   m.hostname(),
		campSeed:   campSeed,
		campaignID: campID,
		ipHash:     ipHash,
		rawIP:      rawIP,
		actorClass: "unknown",
		startedAt:  now,
		mode:       modePrivExec,
	}

	reader := newIACReader(conn)
	writeStr := func(s string) error {
		if s == "" {
			return nil
		}
		_, err := io.WriteString(conn, s)
		return err
	}

	// Send initial banner.
	banner := fmt.Sprintf("\r\n%s Management Console\r\nUser Access Verification\r\n\r\n", sess.hostname)
	if err := writeStr(banner); err != nil {
		telemetry.IncClientAbort("telnet", abortReason(connCtx))
		return
	}

	// Authentication loop.
	if !m.authenticate(connCtx, sess, reader, writeStr) {
		telemetry.IncClientAbort("telnet", abortReason(connCtx))
		return
	}

	// Initialize VFS session for Linux fallback commands.
	vfsCampSeed := sess.campSeed
	if sess.hasCred && sess.cred.IssuedToFingerprint != "" {
		vfsCampSeed = sess.cred.IssuedToFingerprint
	}
	sess.vfs = vfs.NewSession(m.deps, vfs.SessionInfo{
		SessionID:    sess.id,
		CampaignID:   sess.campaignID,
		CampaignSeed: vfsCampSeed,
		SrcIPHash:    sess.ipHash,
		Username:     sess.username,
		Protocol:     "telnet",
	})

	recordOut := func(s string) error {
		if s == "" {
			return nil
		}
		sess.mu.Lock()
		rec := sess.ensureCastLocked()
		_ = rec.Output(s)
		sess.mu.Unlock()
		return writeStr(s)
	}

	motd := fmt.Sprintf("\r\nLast login: %s from 10.255.0.10 on vty0\r\n", now.Add(-3*time.Hour).Format(time.RFC1123))
	if err := recordOut(motd); err != nil {
		m.finalizeSession(sess, time.Now().UTC())
		return
	}

	// Interactive command loop.
	for {
		if connCtx.Err() != nil {
			break
		}
		if err := recordOut(sess.routerPrompt()); err != nil {
			break
		}

		line, ctrlC, err := reader.readLine()
		if ctrlC {
			_ = recordOut("^C\r\n")
			continue
		}
		if err != nil {
			if strings.TrimSpace(line) != "" {
				out, exit := m.execAndRecord(sess, line)
				if out != "" {
					_ = recordOut(toCRLF(out))
				}
				_ = exit
			}
			break
		}

		if strings.TrimSpace(line) == "" {
			continue
		}

		out, exit := m.execAndRecord(sess, line)
		if out != "" {
			if err := recordOut(toCRLF(out)); err != nil {
				break
			}
		}
		if exit {
			_ = recordOut("Connection closed by foreign host.\r\n")
			break
		}
	}

	m.finalizeSession(sess, time.Now().UTC())
}

func (m *Module) authenticate(ctx context.Context, sess *telnetSession, reader *iacReader, writeStr func(string) error) bool {
	fakeFails := m.fakeFailures()
	if fakeFails >= maxLoginAttempts {
		fakeFails = maxLoginAttempts - 1
	}

	for attempt := 1; attempt <= maxLoginAttempts; attempt++ {
		if ctx.Err() != nil {
			return false
		}
		if err := writeStr("Username: "); err != nil {
			return false
		}
		user, ctrlC, err := reader.readLine()
		if ctrlC {
			_ = writeStr("\r\n")
			continue
		}
		if err != nil {
			return false
		}
		user = strings.TrimSpace(user)
		if user == "" {
			continue
		}

		if err := writeStr("Password: "); err != nil {
			return false
		}
		pass, ctrlC, err := reader.readLine()
		if ctrlC {
			_ = writeStr("\r\n")
			continue
		}
		if err != nil {
			return false
		}

		now := time.Now().UTC()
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

		if matched {
			if cred.Username == "" {
				cred.Username = user
			}
			sess.mu.Lock()
			sess.username = user
			sess.password = pass
			sess.authType = "honey_cred"
			sess.honeyCredID = cred.ID
			sess.hasCred = true
			sess.cred = cred
			if cred.CampaignID != "" {
				sess.campaignID = cred.CampaignID
			}
			if cred.IssuedToFingerprint != "" {
				sess.campSeed = cred.IssuedToFingerprint
			}
			sess.actorClass = "ai_agent"
			sess.authed = true
			sess.mode = modePrivExec
			campID := sess.campaignID
			sess.mu.Unlock()

			if m.deps != nil && m.deps.Creds != nil {
				m.deps.Creds.Redeem(cred, "telnet", sess.ipHash, sess.id)
			}
			telemetry.IncAuthAttempt("telnet", "honey_cred", "accepted")
			m.emitAuthEvent(now, campID, sess.id, sess.ipHash, sess.rawIP, user, pass, "honey_cred", "honey_cred", "accepted", &cred, "ai_agent")
			return true
		}

		userClass := classifyUsername(user)
		authType := "root_any"
		if attempt <= fakeFails {
			telemetry.IncAuthAttempt("telnet", userClass, "fake_fail")
			m.emitAuthEvent(now, sess.campaignID, sess.id, sess.ipHash, sess.rawIP, user, pass, authType, userClass, "fake_fail", nil, sess.actorClass)
			if err := writeStr("\r\n% Authentication failed\r\n\r\n"); err != nil {
				return false
			}
			continue
		}

		mode := modeUserExec
		if userClass == "root" || userClass == "admin" {
			mode = modePrivExec
		}

		sess.mu.Lock()
		sess.username = user
		sess.password = pass
		sess.authType = authType
		sess.authed = true
		sess.mode = mode
		campID := sess.campaignID
		actorClass := sess.actorClass
		sess.mu.Unlock()

		telemetry.IncAuthAttempt("telnet", userClass, "accepted")
		m.emitAuthEvent(now, campID, sess.id, sess.ipHash, sess.rawIP, user, pass, authType, userClass, "accepted", nil, actorClass)
		return true
	}
	return false
}

func (m *Module) execAndRecord(sess *telnetSession, cmd string) (string, bool) {
	now := time.Now().UTC()

	sess.mu.Lock()
	var think time.Duration
	if !sess.lastCmdAt.IsZero() {
		think = now.Sub(sess.lastCmdAt)
		if think < 0 {
			think = 0
		}
	}
	sess.lastCmdAt = now
	rec := sess.ensureCastLocked()
	_ = rec.Input(cmd + "\n")
	sess.mu.Unlock()

	if think > 0 {
		telemetry.ObserveThinkTime("telnet", think.Seconds())
	}
	if m.deps != nil && m.deps.Tracker != nil {
		m.deps.Tracker.Observe(sess.ipHash, now)
	}

	intents, _ := forensics.Analyze(cmd)
	cat := forensics.Category(intents)
	telemetry.IncSSHCommand(cat)
	for _, it := range intents {
		telemetry.IncIntent(it.Name, it.MITRE)
	}

	var (
		output string
		tokens core.TokenCounts
		exit   bool
		source string
	)

	if rres := m.execRouterCommand(sess, cmd); rres.handled {
		output = rres.output
		tokens = rres.tokens
		exit = rres.exit
		source = "router"
	} else {
		vres := sess.vfs.Exec(cmd)
		output = vres.Output
		tokens = vres.Tokens
		exit = vres.Exit
		source = "vfs"
	}

	usd := float64(tokens.O200k) * usdPerO200kToken

	sess.mu.Lock()
	sess.totalTokens.Add(tokens)
	sess.estUSD += usd
	sess.cmds = append(sess.cmds, forensics.CommandRecord{
		TS:          now,
		Command:     cmd,
		Output:      truncateStr(output, maxStoredCmdOutput),
		ThinkTimeMs: think.Milliseconds(),
		Tokens:      tokens,
		Intents:     intents,
	})
	campID := sess.campaignID
	actorClass := sess.actorClass
	sess.mu.Unlock()

	if tokens.O200k > 0 {
		telemetry.IncTokensBurned("telnet", "o200k", actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", usd)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned("telnet", "claude", actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned("telnet", "sp", actorClass, tokens.SP)
	}

	intentNames := make([]string, 0, len(intents))
	mitreTags := make([]string, 0, len(intents))
	for _, it := range intents {
		if it.Name != "" {
			intentNames = append(intentNames, it.Name)
		}
		if it.MITRE != "" {
			mitreTags = append(mitreTags, it.MITRE)
		}
	}
	cmdFields := map[string]any{
		"cmd":            cmd,
		"command":        cmd,
		"category":       cat,
		"handler":        source,
		"username":       sess.username,
		"auth_type":      sess.authType,
		"output_bytes":   len(output),
		"output_preview": truncateStr(output, 512),
	}
	if len(intentNames) > 0 {
		cmdFields["intents"] = intentNames
	}
	if len(mitreTags) > 0 {
		cmdFields["mitre"] = mitreTags
	}

	m.emitEvent(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "command",
		CampaignID:    campID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "telnet",
		Module:        "telnet",
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
		BytesSent:     int64(len(output)),
		Tokens:        tokens,
		Estimated:     true,
		ActorClass:    actorClass,
		Fields:        cmdFields,
	})

	return output, exit
}

func (m *Module) finalizeSession(sess *telnetSession, endedAt time.Time) {
	sess.mu.Lock()
	rec := sess.ensureCastLocked()
	_ = rec.Close()
	castBytes := append([]byte(nil), sess.castBuf.Bytes()...)

	cmds := make([]forensics.CommandRecord, len(sess.cmds))
	copy(cmds, sess.cmds)
	totalTokens := sess.totalTokens
	estUSD := sess.estUSD
	campID := sess.campaignID
	username := sess.username
	password := sess.password
	authType := sess.authType
	honeyCredID := sess.honeyCredID
	actorClass := sess.actorClass
	authed := sess.authed
	startedAt := sess.startedAt
	sess.mu.Unlock()

	if !authed {
		return
	}

	if actorClass == "" || actorClass == "unknown" {
		actorClass = classify.Classify(classify.Signals{
			ThinkTime:     avgThinkDuration(cmds),
			RequestCount:  len(cmds),
			RedeemedCred:  authType == "honey_cred",
			HasShellInput: len(cmds) > 0,
		})
	}

	storedPass := password
	if m.maskPasswords() {
		storedPass = formatMaskedPassword(password)
	}

	rep := forensics.BuildReport(forensics.SessionInput{
		SessionID:   sess.id,
		CampaignID:  campID,
		Protocol:    "telnet",
		SrcIPHash:   sess.ipHash,
		Username:    username,
		Password:    storedPass,
		AuthType:    authType,
		ActorClass:  actorClass,
		StartedAt:   startedAt,
		EndedAt:     endedAt,
		Commands:    cmds,
		TotalTokens: totalTokens,
		EstUSD:      estUSD,
	})

	intentsJSON, _ := json.Marshal(rep.Intents)
	mitreJSON, _ := json.Marshal(rep.MITRETags)
	iocsJSON, _ := json.Marshal(rep.IOCs)
	commandsJSON, _ := json.Marshal(rep.Commands)

	if m.deps != nil && m.deps.Store != nil {
		_ = m.deps.Store.SaveShellSession(telemetry.ShellSession{
			SessionID:    sess.id,
			CampaignID:   campID,
			Protocol:     "telnet",
			Username:     username,
			Password:     storedPass,
			AuthType:     authType,
			HoneyCredID:  honeyCredID,
			StartedAt:    startedAt,
			EndedAt:      endedAt,
			IntentsJSON:  intentsJSON,
			MitreJSON:    mitreJSON,
			IOCsJSON:     iocsJSON,
			CommandsJSON: commandsJSON,
			SummaryText:  rep.ExecutiveSummary,
			Cast:         castBytes,
		})
		if campID != "" {
			_ = m.deps.Store.LinkCampaign(campID, "telnet", actorClass, endedAt)
		}
	}

	m.emitEvent(telemetry.Event{
		TS:            endedAt,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "session_end",
		CampaignID:    campID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "telnet",
		Module:        "telnet",
		Persona:       m.persona(),
		Tokens:        totalTokens,
		Estimated:     true,
		ActorClass:    actorClass,
		Fields: map[string]any{
			"duration_ms": endedAt.Sub(startedAt).Milliseconds(),
			"commands":    len(cmds),
			"auth_type":   authType,
			"username":    username,
		},
	})
}

func (m *Module) emitAuthEvent(
	ts time.Time,
	campaignID, sessionID, ipHash, rawIP, user, pass, authType, userClass, result string,
	cred *honeycreds.Cred,
	actorClass string,
) {
	fields := map[string]any{
		"auth_type":      authType,
		"username":       user,
		"username_class": userClass,
		"result":         result,
	}
	if m.maskPasswords() {
		sum := sha256.Sum256([]byte(pass))
		fields["password_masked"] = true
		fields["password_len"] = len(pass)
		fields["password_sha256"] = hex.EncodeToString(sum[:8])
	} else {
		fields["password"] = pass
	}
	if cred != nil {
		fields["cred_id"] = cred.ID
		fields["source_proto"] = cred.SourceProto
	}
	m.emitEvent(telemetry.Event{
		TS:            ts,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "auth",
		CampaignID:    campaignID,
		SessionID:     sessionID,
		SrcIPHash:     ipHash,
		SrcIP:         rawIP,
		Protocol:      "telnet",
		Module:        "telnet",
		Persona:       m.persona(),
		ActorClass:    actorClass,
		Fields:        fields,
	})
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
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

func formatMaskedPassword(pass string) string {
	sum := sha256.Sum256([]byte(pass))
	return fmt.Sprintf("sha256:%s (len=%d)", hex.EncodeToString(sum[:8]), len(pass))
}

func abortReason(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return "rst"
}

func toCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func avgThinkDuration(cmds []forensics.CommandRecord) time.Duration {
	var sum int64
	var count int64
	for _, c := range cmds {
		if c.ThinkTimeMs > 0 {
			sum += c.ThinkTimeMs
			count++
		}
	}
	if count == 0 {
		return 0
	}
	return time.Duration(sum/count) * time.Millisecond
}
