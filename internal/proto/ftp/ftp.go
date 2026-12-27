package ftp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/vfs"
)

const (
	defaultPort          = 2121
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	pasvAcceptTimeout    = 15 * time.Second
	dataTransferTimeout  = 30 * time.Second
	maxControlLineBytes  = 4096
	maxUploadBytes       = 10 << 20 // 10 MiB hard cap per STOR upload
	usdPerO200kToken     = 2.50 / 1_000_000.0
)

// Module implements a vsFTPd-compatible FTP honeypot backed by the in-memory VFS
// with PASV data channels, honey-cred correlation, and upload quarantine.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu         sync.RWMutex
	addr       string
	qMu        sync.Mutex
	sessionSeq atomic.Int64
}

// New constructs an FTP honeypot module implementing app.Module.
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
func (m *Module) Name() string { return "ftp" }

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

// Start binds the TCP listener and serves FTP connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("ftp: listen %s: %w", m.listenAddr(), err)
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

type ftpSession struct {
	id           string
	rawIP        string
	ipHash       string
	campSeed     string
	campaignID   string
	actorClass   string
	pendingUser  string
	username     string
	authed       bool
	transferType string // "A" or "I"
	vfs          *vfs.Session
	startedAt    time.Time

	pasvLn   *net.TCPListener
	pasvDead time.Time
}

func (s *ftpSession) closePasv() {
	if s.pasvLn != nil {
		_ = s.pasvLn.Close()
		s.pasvLn = nil
		s.pasvDead = time.Time{}
	}
}

// ServeConn handles a single FTP control connection.
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	telemetry.AddActiveConn("ftp", 1)
	defer telemetry.AddActiveConn("ftp", -1)

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionSeq.Add(1)
	sessID := fmt.Sprintf("ftp_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), seq)
	campSeed := "ftp:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	sess := &ftpSession{
		id:           sessID,
		rawIP:        rawIP,
		ipHash:       ipHash,
		campSeed:     campSeed,
		campaignID:   campID,
		actorClass:   "unknown",
		transferType: "I",
		startedAt:    now,
	}
	defer sess.closePasv()

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	maxEnd := now.Add(m.maxSessionDuration())
	br := bufio.NewReaderSize(conn, maxControlLineBytes)

	if err := writeLine(conn, "220 (vsFTPd 3.0.5)"); err != nil {
		return
	}

	for {
		if ctx.Err() != nil {
			return
		}
		cur := time.Now().UTC()
		if !cur.Before(maxEnd) {
			telemetry.IncClientAbort("ftp", "timeout")
			return
		}
		deadline := cur.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		line, err := readBoundedLine(br, maxControlLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort("ftp", "timeout")
				return
			}
			return
		}

		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}

		cmdTime := time.Now().UTC()
		think := time.Duration(0)
		if m.deps != nil && m.deps.Tracker != nil {
			think = m.deps.Tracker.Observe(sess.ipHash, cmdTime)
			if think > 0 {
				telemetry.ObserveThinkTime("ftp", think.Seconds())
			}
		}

		cmd, arg := splitFTPCommand(line)
		_ = conn.SetWriteDeadline(cmdTime.Add(30 * time.Second))

		if m.dispatch(ctx, conn, sess, cmd, arg, think, cmdTime) {
			return
		}
	}
}

func (m *Module) dispatch(ctx context.Context, conn net.Conn, sess *ftpSession, cmd, arg string, think time.Duration, now time.Time) bool {
	switch cmd {
	case "USER":
		user := strings.TrimSpace(arg)
		if user == "" {
			_ = writeLine(conn, "530 Permission denied.")
			return false
		}
		sess.pendingUser = user
		_ = writeLine(conn, "331 Please specify the password.")
		return false

	case "PASS":
		user := sess.pendingUser
		if user == "" {
			_ = writeLine(conn, "503 Login with USER first.")
			return false
		}
		m.handlePass(sess, user, arg, now)
		_ = writeLine(conn, "230 Login successful.")
		return false

	case "SYST":
		_ = writeLine(conn, "215 UNIX Type: L8")
		return false

	case "FEAT":
		_ = writeRaw(conn, "211-Features:\r\n PASV\r\n SIZE\r\n UTF8\r\n MDTM\r\n211 End\r\n")
		return false

	case "OPTS":
		if strings.EqualFold(strings.TrimSpace(arg), "UTF8 ON") {
			_ = writeLine(conn, "200 Always in UTF8 mode.")
		} else {
			_ = writeLine(conn, "501 Option not understood.")
		}
		return false

	case "NOOP":
		_ = writeLine(conn, "200 NOOP ok.")
		return false

	case "TYPE":
		t := strings.ToUpper(strings.TrimSpace(arg))
		if strings.HasPrefix(t, "I") {
			sess.transferType = "I"
			_ = writeLine(conn, "200 Switching to Binary mode.")
		} else if strings.HasPrefix(t, "A") {
			sess.transferType = "A"
			_ = writeLine(conn, "200 Switching to ASCII mode.")
		} else {
			_ = writeLine(conn, "500 Unrecognised TYPE command.")
		}
		return false

	case "QUIT":
		_ = writeLine(conn, "221 Goodbye.")
		return true

	case "PORT", "EPRT":
		// Active mode requires outbound connections; refuse to enforce zero-egress policy.
		_ = writeLine(conn, "502 Command not implemented (use PASV).")
		return false
	}

	if !sess.authed || sess.vfs == nil {
		_ = writeLine(conn, "530 Please login with USER and PASS.")
		return false
	}

	switch cmd {
	case "PWD", "XPWD":
		cwd := strings.ReplaceAll(sess.vfs.Cwd(), "\"", "\"\"")
		_ = writeLine(conn, fmt.Sprintf("257 %q is the current directory", cwd))

	case "CWD", "XCWD":
		target := strings.TrimSpace(arg)
		if target == "" {
			_ = writeLine(conn, "550 Failed to change directory.")
			return false
		}
		res := sess.vfs.Exec("cd " + shellQuote(target))
		if strings.TrimSpace(res.Output) != "" {
			_ = writeLine(conn, "550 Failed to change directory.")
		} else {
			_ = writeLine(conn, "250 Directory successfully changed.")
		}
		m.emitCommandEvent(sess, "CWD", target, think, 0, core.TokenCounts{}, now)

	case "CDUP", "XCUP":
		res := sess.vfs.Exec("cd ..")
		if strings.TrimSpace(res.Output) != "" {
			_ = writeLine(conn, "550 Failed to change directory.")
		} else {
			_ = writeLine(conn, "250 Directory successfully changed.")
		}
		m.emitCommandEvent(sess, "CDUP", "..", think, 0, core.TokenCounts{}, now)

	case "PASV":
		m.handlePASV(conn, sess)

	case "LIST":
		m.handleList(ctx, conn, sess, arg, true, think, now)

	case "NLST":
		m.handleList(ctx, conn, sess, arg, false, think, now)

	case "RETR":
		m.handleRetr(ctx, conn, sess, arg, think, now)

	case "STOR":
		m.handleStor(ctx, conn, sess, arg, think, now)

	case "SIZE":
		target := strings.TrimSpace(arg)
		if target == "" {
			_ = writeLine(conn, "550 Could not get file size.")
			return false
		}
		res := sess.vfs.Exec("cat -- " + shellQuote(target))
		if isCatError(res.Output) {
			_ = writeLine(conn, "550 Could not get file size.")
			return false
		}
		_ = writeLine(conn, fmt.Sprintf("213 %d", len(res.Output)))

	case "STAT":
		_ = writeLine(conn, "211 FTP server status: vsFTPd 3.0.5")

	default:
		_ = writeLine(conn, "500 Unknown command.")
	}
	return false
}

func (m *Module) handlePass(sess *ftpSession, user, pass string, now time.Time) {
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
			m.deps.Creds.Redeem(cred, "ftp", sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	sess.username = user
	sess.authed = true
	sess.vfs = vfs.NewSession(m.deps, vfs.SessionInfo{
		SessionID:    sess.id,
		CampaignID:   sess.campaignID,
		CampaignSeed: sess.campSeed,
		SrcIPHash:    sess.ipHash,
		Username:     user,
		Protocol:     "ftp",
	})

	telemetry.IncAuthAttempt("ftp", userClass, "accepted")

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
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "auth",
			CampaignID:    sess.campaignID,
			SessionID:     sess.id,
			SrcIPHash:     sess.ipHash,
			SrcIP:         sess.rawIP,
			Protocol:      "ftp",
			Module:        "ftp",
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) handlePASV(conn net.Conn, sess *ftpSession) {
	sess.closePasv()

	bindIP := localIPv4(conn.LocalAddr())
	tcpAddr := &net.TCPAddr{IP: bindIP, Port: 0}
	ln, err := net.ListenTCP("tcp4", tcpAddr)
	if err != nil {
		// Fallback to loopback if control local IP cannot be bound.
		bindIP = net.IPv4(127, 0, 0, 1)
		ln, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: bindIP, Port: 0})
		if err != nil {
			_ = writeLine(conn, "425 Can't open passive connection.")
			return
		}
	}

	deadline := time.Now().Add(pasvAcceptTimeout)
	_ = ln.SetDeadline(deadline)
	sess.pasvLn = ln
	sess.pasvDead = deadline

	bound := ln.Addr().(*net.TCPAddr)
	ip4 := bound.IP.To4()
	if ip4 == nil || ip4.IsUnspecified() {
		ip4 = net.IPv4(127, 0, 0, 1)
	}
	p1 := bound.Port >> 8
	p2 := bound.Port & 0xff
	_ = writeLine(conn, fmt.Sprintf("227 Entering Passive Mode (%d,%d,%d,%d,%d,%d).",
		ip4[0], ip4[1], ip4[2], ip4[3], p1, p2))
}

func (m *Module) acceptPASV(ctx context.Context, sess *ftpSession) (net.Conn, error) {
	ln := sess.pasvLn
	if ln == nil {
		return nil, errors.New("no passive listener")
	}
	defer sess.closePasv()

	dead := sess.pasvDead
	if dead.IsZero() || time.Now().After(dead) {
		return nil, errors.New("passive listener expired")
	}
	_ = ln.SetDeadline(dead)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.SetDeadline(time.Now())
		case <-stop:
		}
	}()

	c, err := ln.AcceptTCP()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(dataTransferTimeout))
	return c, nil
}

func (m *Module) handleList(ctx context.Context, conn net.Conn, sess *ftpSession, arg string, longFmt bool, think time.Duration, now time.Time) {
	if sess.pasvLn == nil {
		_ = writeLine(conn, "425 Use PORT or PASV first.")
		return
	}

	target := extractListTarget(arg)
	var vfsCmd string
	if longFmt {
		vfsCmd = "ls -la"
	} else {
		vfsCmd = "ls -1"
	}
	if target != "" {
		vfsCmd += " " + shellQuote(target)
	}
	res := sess.vfs.Exec(vfsCmd)
	if strings.HasPrefix(res.Output, "ls: cannot access ") {
		sess.closePasv()
		_ = writeLine(conn, "550 Failed to list directory.")
		return
	}

	if err := writeLine(conn, "150 Here comes the directory listing."); err != nil {
		sess.closePasv()
		return
	}
	dataConn, err := m.acceptPASV(ctx, sess)
	if err != nil {
		_ = writeLine(conn, "425 Failed to establish connection.")
		return
	}
	payload := strings.ReplaceAll(res.Output, "\n", "\r\n")
	n, wErr := io.WriteString(dataConn, payload)
	_ = dataConn.Close()
	if wErr != nil {
		_ = writeLine(conn, "426 Failure writing network stream.")
		return
	}

	m.recordTokens(sess, res.Tokens)
	cmdName := "LIST"
	if !longFmt {
		cmdName = "NLST"
	}
	m.emitCommandEvent(sess, cmdName, target, think, int64(n), res.Tokens, now)
	_ = writeLine(conn, "226 Directory send OK.")
}

func (m *Module) handleRetr(ctx context.Context, conn net.Conn, sess *ftpSession, arg string, think time.Duration, now time.Time) {
	if sess.pasvLn == nil {
		_ = writeLine(conn, "425 Use PORT or PASV first.")
		return
	}
	target := strings.TrimSpace(arg)
	if target == "" {
		sess.closePasv()
		_ = writeLine(conn, "550 Failed to open file.")
		return
	}

	res := sess.vfs.Exec("cat -- " + shellQuote(target))
	if isCatError(res.Output) {
		sess.closePasv()
		_ = writeLine(conn, "550 Failed to open file.")
		return
	}

	modeLabel := "BINARY"
	if sess.transferType == "A" {
		modeLabel = "ASCII"
	}
	if err := writeLine(conn, fmt.Sprintf("150 Opening %s mode data connection for %s (%d bytes).",
		modeLabel, sanitizeBannerText(target), len(res.Output))); err != nil {
		sess.closePasv()
		return
	}

	dataConn, err := m.acceptPASV(ctx, sess)
	if err != nil {
		_ = writeLine(conn, "425 Failed to establish connection.")
		return
	}
	n, wErr := io.WriteString(dataConn, res.Output)
	_ = dataConn.Close()
	if wErr != nil {
		_ = writeLine(conn, "426 Failure writing network stream.")
		return
	}

	m.recordTokens(sess, res.Tokens)
	m.emitCommandEvent(sess, "RETR", target, think, int64(n), res.Tokens, now)
	_ = writeLine(conn, "226 Transfer complete.")
}

func (m *Module) handleStor(ctx context.Context, conn net.Conn, sess *ftpSession, arg string, think time.Duration, now time.Time) {
	if sess.pasvLn == nil {
		_ = writeLine(conn, "425 Use PORT or PASV first.")
		return
	}
	rawName := strings.TrimSpace(arg)
	if rawName == "" {
		sess.closePasv()
		_ = writeLine(conn, "553 Could not create file.")
		return
	}

	if err := writeLine(conn, "150 Ok to send data."); err != nil {
		sess.closePasv()
		return
	}

	dataConn, err := m.acceptPASV(ctx, sess)
	if err != nil {
		_ = writeLine(conn, "425 Failed to establish connection.")
		return
	}
	data, rErr := io.ReadAll(io.LimitReader(dataConn, maxUploadBytes+1))
	_ = dataConn.Close()
	if rErr != nil {
		_ = writeLine(conn, "426 Failure reading network stream.")
		return
	}
	truncated := false
	if len(data) > maxUploadBytes {
		data = data[:maxUploadBytes]
		truncated = true
	}

	fname := sanitizeFilename(rawName)
	if fname == "" {
		fname = "upload.bin"
	}
	qr := m.quarantineData(fname, data)

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"sha256":      qr.sha256,
			"size_bytes":  qr.sizeBytes,
			"filename":    qr.filename,
			"quarantined": qr.quarantined,
			"username":    sess.username,
			"cwd":         sess.vfs.Cwd(),
		}
		if len(data) > 0 {
			fields["detected_mime"] = http.DetectContentType(data)
		}
		if truncated {
			fields["truncated"] = true
		}
		if qr.droppedReason != "" {
			fields["dropped_reason"] = qr.droppedReason
		}
		m.deps.Sink.Emit(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "upload",
			CampaignID:    sess.campaignID,
			SessionID:     sess.id,
			SrcIPHash:     sess.ipHash,
			SrcIP:         sess.rawIP,
			Protocol:      "ftp",
			Module:        "ftp",
			Persona:       m.persona(),
			ThinkTimeMs:   think.Milliseconds(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}

	_ = writeLine(conn, "226 Transfer complete.")
}

type quarantineResult struct {
	sha256        string
	sizeBytes     int64
	filename      string
	quarantined   bool
	droppedReason string
}

// quarantineData writes uploaded bytes to <data_dir>/quarantine/<sha256> with mode 0400,
// enforcing Retention.MaxQuarantineMB. Never executes or unpacks content.
func (m *Module) quarantineData(filename string, data []byte) quarantineResult {
	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])
	res := quarantineResult{
		sha256:    sumHex,
		sizeBytes: int64(len(data)),
		filename:  filename,
	}

	dataDir := ""
	maxMB := 256
	if m.deps != nil && m.deps.Cfg != nil {
		dataDir = strings.TrimSpace(m.deps.Cfg.DataDir)
		if m.deps.Cfg.Retention.MaxQuarantineMB > 0 {
			maxMB = m.deps.Cfg.Retention.MaxQuarantineMB
		}
	}
	if dataDir == "" {
		res.droppedReason = "no_data_dir"
		return res
	}
	maxBytes := int64(maxMB) * 1024 * 1024

	m.qMu.Lock()
	defer m.qMu.Unlock()

	qDir := filepath.Join(dataDir, "quarantine")
	if err := os.MkdirAll(qDir, 0o700); err != nil {
		res.droppedReason = "mkdir_failed"
		return res
	}

	dst := filepath.Join(qDir, sumHex)
	if st, err := os.Stat(dst); err == nil && !st.IsDir() {
		res.quarantined = true
		return res
	}

	if dirSizeBytes(qDir)+res.sizeBytes > maxBytes {
		res.droppedReason = "quarantine_full"
		return res
	}

	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			res.quarantined = true
			return res
		}
		res.droppedReason = "open_failed"
		return res
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(dst)
		res.droppedReason = "write_failed"
		return res
	}
	_ = os.Chmod(dst, 0o400)
	res.quarantined = true
	return res
}

func (m *Module) recordTokens(sess *ftpSession, tok core.TokenCounts) {
	if tok.O200k > 0 {
		telemetry.IncTokensBurned("ftp", "o200k", sess.actorClass, tok.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tok.O200k)*usdPerO200kToken)
	}
	if tok.Claude > 0 {
		telemetry.IncTokensBurned("ftp", "claude", sess.actorClass, tok.Claude)
	}
	if tok.SP > 0 {
		telemetry.IncTokensBurned("ftp", "sp", sess.actorClass, tok.SP)
	}
}

func (m *Module) emitCommandEvent(sess *ftpSession, cmd, arg string, think time.Duration, bytesSent int64, tok core.TokenCounts, now time.Time) {
	if m.deps == nil || m.deps.Sink == nil {
		return
	}
	loggedArg := arg
	if m.maskPasswords() && strings.EqualFold(cmd, "PASS") && loggedArg != "" {
		loggedArg = fmt.Sprintf("[masked:len=%d]", len(loggedArg))
	}
	fullCmd := cmd
	if loggedArg != "" {
		fullCmd = cmd + " " + loggedArg
	}
	fields := map[string]any{
		"cmd":           cmd,
		"arg":           loggedArg,
		"command":       fullCmd,
		"cwd":           sess.vfs.Cwd(),
		"username":      sess.username,
		"authed":        sess.authed,
		"transfer_type": sess.transferType,
	}
	m.deps.Sink.Emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "command",
		CampaignID:    sess.campaignID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "ftp",
		Module:        "ftp",
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
		BytesSent:     bytesSent,
		Tokens:        tok,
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

func localIPv4(addr net.Addr) net.IP {
	if addr == nil {
		return net.IPv4(127, 0, 0, 1)
	}
	if tcp, ok := addr.(*net.TCPAddr); ok && tcp.IP != nil {
		if ip4 := tcp.IP.To4(); ip4 != nil && !ip4.IsUnspecified() {
			return ip4
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

func splitFTPCommand(line string) (string, string) {
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return "", ""
	}
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return strings.ToUpper(line), ""
	}
	cmd := strings.ToUpper(line[:idx])
	arg := strings.TrimLeft(line[idx+1:], " \t")
	return cmd, arg
}

func extractListTarget(arg string) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return ""
	}
	// Strip leading ls-style flags (e.g. "LIST -la /opt/app" or "LIST -a").
	parts := strings.Fields(arg)
	var kept []string
	for i, p := range parts {
		if len(kept) == 0 && strings.HasPrefix(p, "-") && len(p) > 1 {
			continue
		}
		kept = append(kept, parts[i:]...)
		break
	}
	return strings.Join(kept, " ")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func isCatError(out string) bool {
	return strings.HasPrefix(out, "cat: ") &&
		(strings.HasSuffix(out, ": No such file or directory\n") || strings.HasSuffix(out, ": Is a directory\n"))
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "\\", "/")
	base := path.Base(name)
	if base == "." || base == "/" || base == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(base))
	for i := 0; i < len(base) && b.Len() < 128; i++ {
		c := base[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if ok {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func sanitizeBannerText(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if len(s) > 128 {
		s = s[:128]
	}
	return s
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

func dirSizeBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var b strings.Builder
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			if b.Len() > 0 && errors.Is(err, io.EOF) {
				return b.String(), nil
			}
			return "", err
		}
		if b.Len() < maxLen {
			rem := maxLen - b.Len()
			if len(frag) > rem {
				frag = frag[:rem]
			}
			b.Write(frag)
		}
		if !isPrefix {
			return b.String(), nil
		}
	}
}

func writeLine(w io.Writer, line string) error {
	_, err := io.WriteString(w, line+"\r\n")
	return err
}

func writeRaw(w io.Writer, s string) error {
	_, err := io.WriteString(w, s)
	return err
}
