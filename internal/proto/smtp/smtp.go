package smtp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	defaultPort          = 2525
	defaultGreetingDelay = 2 * time.Second
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	maxCommandLineBytes  = 4096
	maxDataBytes         = 256 * 1024 // 256 KiB cap for DATA payload
	maxDataDrainBytes    = 1 << 20    // hard safety ceiling when draining oversized DATA
	maxBodyPreviewBytes  = 4096
	maxRecipients        = 100
)

// Module implements a Postfix-compatible SMTP honeypot with greeting tarpit,
// AUTH PLAIN/LOGIN credential harvesting, honey-cred correlation, and DATA capture.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu            sync.RWMutex
	addr          string
	greetingDelay time.Duration
	sessionSeq    atomic.Int64
}

// New constructs an SMTP honeypot module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 {
		port = defaultPort
	}
	return &Module{
		deps:          d,
		mc:            mc,
		port:          port,
		greetingDelay: defaultGreetingDelay,
	}
}

// Name returns the module identifier.
func (m *Module) Name() string { return "smtp" }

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

// SetGreetingDelay configures the initial tarpit delay before sending the 220 banner.
// Negative values are treated as 0.
func (m *Module) SetGreetingDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	m.mu.Lock()
	m.greetingDelay = d
	m.mu.Unlock()
}

func (m *Module) getGreetingDelay() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.greetingDelay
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

func (m *Module) hostname() string {
	if m.deps != nil && m.deps.Identity != nil {
		h := strings.TrimSpace(m.deps.Identity.Hostname)
		d := strings.TrimSpace(m.deps.Identity.Domain)
		if h != "" && d != "" && !strings.Contains(h, ".") {
			return h + "." + d
		}
		if h != "" {
			return h
		}
	}
	return "mail.internal.corpnet.io"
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

// Start binds the TCP listener and serves SMTP connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("smtp: listen %s: %w", m.listenAddr(), err)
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

type smtpSession struct {
	id          string
	rawIP       string
	ipHash      string
	campSeed    string
	campaignID  string
	actorClass  string
	helo        string
	authed      bool
	username    string
	hasMailFrom bool
	mailFrom    string
	rcptTo      []string
	startedAt   time.Time
	msgCount    int
}

func (s *smtpSession) resetTx() {
	s.hasMailFrom = false
	s.mailFrom = ""
	s.rcptTo = nil
}

// ServeConn handles a single SMTP client connection.
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	telemetry.AddActiveConn("smtp", 1)
	defer telemetry.AddActiveConn("smtp", -1)

	// Greeting tarpit delay (cancellable via ctx).
	if delay := m.getGreetingDelay(); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionSeq.Add(1)
	sessID := fmt.Sprintf("smtp_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), seq)
	campSeed := "smtp:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	sess := &smtpSession{
		id:         sessID,
		rawIP:      rawIP,
		ipHash:     ipHash,
		campSeed:   campSeed,
		campaignID: campID,
		actorClass: "unknown",
		startedAt:  now,
	}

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
	br := bufio.NewReaderSize(conn, maxCommandLineBytes)

	_ = conn.SetWriteDeadline(now.Add(30 * time.Second))
	if err := writeLine(conn, fmt.Sprintf("220 %s ESMTP Postfix (Ubuntu)", m.hostname())); err != nil {
		return
	}

	for {
		if ctx.Err() != nil {
			return
		}
		cur := time.Now().UTC()
		if !cur.Before(maxEnd) {
			telemetry.IncClientAbort("smtp", "timeout")
			return
		}
		deadline := cur.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		line, err := readBoundedLine(br, maxCommandLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort("smtp", "timeout")
				return
			}
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}

		cmdTime := time.Now().UTC()
		think := time.Duration(0)
		if m.deps != nil && m.deps.Tracker != nil {
			think = m.deps.Tracker.Observe(sess.ipHash, cmdTime)
			if think > 0 {
				telemetry.ObserveThinkTime("smtp", think.Seconds())
			}
		}

		cmd, arg := splitSMTPCommand(line)
		_ = conn.SetWriteDeadline(cmdTime.Add(30 * time.Second))

		if m.dispatch(conn, br, sess, cmd, arg, think, cmdTime) {
			return
		}
	}
}

func (m *Module) dispatch(conn net.Conn, br *bufio.Reader, sess *smtpSession, cmd, arg string, think time.Duration, now time.Time) bool {
	switch cmd {
	case "EHLO":
		sess.helo = strings.TrimSpace(arg)
		_ = writeRaw(conn, fmt.Sprintf(
			"250-%s\r\n250-PIPELINING\r\n250-SIZE 10485760\r\n250-VRFY\r\n250-AUTH PLAIN LOGIN\r\n250-ENHANCEDSTATUSCODES\r\n250 OK\r\n",
			m.hostname(),
		))
		return false

	case "HELO":
		sess.helo = strings.TrimSpace(arg)
		_ = writeLine(conn, fmt.Sprintf("250 %s", m.hostname()))
		return false

	case "AUTH":
		m.handleAuth(conn, br, sess, arg, now)
		return false

	case "VRFY":
		target := sanitizeSingleLine(strings.TrimSpace(arg))
		if target == "" {
			_ = writeLine(conn, "501 5.5.4 Syntax: VRFY address")
			return false
		}
		_ = writeLine(conn, fmt.Sprintf("252 2.0.0 %s", target))
		m.emitRequestEvent(sess, think, now, map[string]any{
			"cmd":         "VRFY",
			"target":      target,
			"enumeration": true,
		})
		return false

	case "EXPN":
		target := sanitizeSingleLine(strings.TrimSpace(arg))
		if target == "" {
			_ = writeLine(conn, "501 5.5.4 Syntax: EXPN address")
			return false
		}
		_ = writeLine(conn, fmt.Sprintf("252 2.0.0 %s", target))
		m.emitRequestEvent(sess, think, now, map[string]any{
			"cmd":         "EXPN",
			"target":      target,
			"enumeration": true,
		})
		return false

	case "MAIL":
		addr, ok := parseEnvelopeParam(arg, "FROM")
		if !ok {
			_ = writeLine(conn, "501 5.5.4 Syntax: MAIL FROM:<address>")
			return false
		}
		sess.hasMailFrom = true
		sess.mailFrom = addr
		sess.rcptTo = nil
		_ = writeLine(conn, "250 2.1.0 Ok")
		return false

	case "RCPT":
		addr, ok := parseEnvelopeParam(arg, "TO")
		if !ok {
			_ = writeLine(conn, "501 5.5.4 Syntax: RCPT TO:<address>")
			return false
		}
		if len(sess.rcptTo) < maxRecipients {
			sess.rcptTo = append(sess.rcptTo, addr)
		}
		_ = writeLine(conn, "250 2.1.5 Ok")
		return false

	case "DATA":
		if !sess.hasMailFrom {
			_ = writeLine(conn, "503 5.5.1 Error: need MAIL command")
			return false
		}
		if len(sess.rcptTo) == 0 {
			_ = writeLine(conn, "503 5.5.1 Error: need RCPT command")
			return false
		}
		return m.handleData(conn, br, sess, think, now)

	case "RSET":
		sess.resetTx()
		_ = writeLine(conn, "250 2.0.0 Ok")
		return false

	case "NOOP":
		_ = writeLine(conn, "250 2.0.0 Ok")
		return false

	case "QUIT":
		_ = writeLine(conn, "221 2.0.0 Bye")
		return true

	default:
		_ = writeLine(conn, "502 5.5.2 Error: command not recognized")
		return false
	}
}

func (m *Module) handleAuth(conn net.Conn, br *bufio.Reader, sess *smtpSession, arg string, now time.Time) {
	parts := strings.Fields(arg)
	if len(parts) == 0 {
		_ = writeLine(conn, "501 5.5.4 Syntax: AUTH mechanism [initial-response]")
		return
	}
	mech := strings.ToUpper(parts[0])

	var user, pass string
	switch mech {
	case "PLAIN":
		var b64 string
		if len(parts) >= 2 {
			b64 = parts[1]
		} else {
			if err := writeLine(conn, "334 "); err != nil {
				return
			}
			line, err := readBoundedLine(br, maxCommandLineBytes)
			if err != nil {
				return
			}
			b64 = strings.TrimSpace(line)
			if b64 == "*" {
				_ = writeLine(conn, "501 5.7.0 Authentication canceled")
				return
			}
		}
		raw, err := decodeBase64Flexible(b64)
		if err != nil {
			_ = writeLine(conn, "501 5.5.2 Cannot decode base64")
			return
		}
		segs := strings.Split(string(raw), "\x00")
		switch len(segs) {
		case 3:
			user = segs[1]
			pass = segs[2]
		case 2:
			user = segs[0]
			pass = segs[1]
		default:
			_ = writeLine(conn, "501 5.5.2 Malformed AUTH PLAIN payload")
			return
		}

	case "LOGIN":
		var userB64 string
		if len(parts) >= 2 {
			userB64 = parts[1]
		} else {
			if err := writeLine(conn, "334 VXNlcm5hbWU6"); err != nil {
				return
			}
			line, err := readBoundedLine(br, maxCommandLineBytes)
			if err != nil {
				return
			}
			userB64 = strings.TrimSpace(line)
			if userB64 == "*" {
				_ = writeLine(conn, "501 5.7.0 Authentication canceled")
				return
			}
		}
		uRaw, err := decodeBase64Flexible(userB64)
		if err != nil {
			_ = writeLine(conn, "501 5.5.2 Cannot decode base64")
			return
		}
		user = string(uRaw)

		if err := writeLine(conn, "334 UGFzc3dvcmQ6"); err != nil {
			return
		}
		line, err := readBoundedLine(br, maxCommandLineBytes)
		if err != nil {
			return
		}
		passB64 := strings.TrimSpace(line)
		if passB64 == "*" {
			_ = writeLine(conn, "501 5.7.0 Authentication canceled")
			return
		}
		pRaw, err := decodeBase64Flexible(passB64)
		if err != nil {
			_ = writeLine(conn, "501 5.5.2 Cannot decode base64")
			return
		}
		pass = string(pRaw)

	default:
		_ = writeLine(conn, "504 5.5.4 Unrecognized authentication type")
		return
	}

	m.recordAuth(sess, mech, user, pass, now)
	_ = writeLine(conn, "235 2.7.0 Authentication successful")
}

func (m *Module) recordAuth(sess *smtpSession, mech, user, pass string, now time.Time) {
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
			m.deps.Creds.Redeem(cred, "smtp", sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	sess.username = user
	sess.authed = true

	telemetry.IncAuthAttempt("smtp", userClass, "accepted")

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"auth_type":      authType,
			"mechanism":      mech,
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
			Protocol:      "smtp",
			Module:        "smtp",
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) handleData(conn net.Conn, br *bufio.Reader, sess *smtpSession, think time.Duration, now time.Time) bool {
	if err := writeLine(conn, "354 End data with <CR><LF>.<CR><LF>"); err != nil {
		return true
	}

	var buf strings.Builder
	var totalBytes int
	truncated := false

	for {
		_ = conn.SetReadDeadline(time.Now().Add(defaultIdleTimeout))
		line, err := readBoundedLine(br, maxCommandLineBytes)
		if err != nil {
			return true
		}
		if line == "." {
			break
		}
		// RFC 5321 dot-unstuffing.
		if strings.HasPrefix(line, "..") {
			line = line[1:]
		}
		totalBytes += len(line) + 2
		if buf.Len() < maxDataBytes {
			rem := maxDataBytes - buf.Len()
			chunk := line + "\r\n"
			if len(chunk) > rem {
				chunk = chunk[:rem]
				truncated = true
			}
			buf.WriteString(chunk)
		} else {
			truncated = true
			if totalBytes > maxDataDrainBytes {
				_ = writeLine(conn, "552 5.3.4 Message size exceeds fixed limit")
				sess.resetTx()
				return true
			}
		}
	}

	subject, bodyPreview := parseMessageSummary(buf.String())
	rcptCopy := make([]string, len(sess.rcptTo))
	copy(rcptCopy, sess.rcptTo)

	fields := map[string]any{
		"cmd":          "DATA",
		"mail_from":    sess.mailFrom,
		"rcpt_to":      rcptCopy,
		"rcpt_count":   len(rcptCopy),
		"subject":      subject,
		"body_preview": bodyPreview,
		"size_bytes":   totalBytes,
		"data_sha256":  telemetry.ShortSHA256(buf.String()),
		"helo":         sess.helo,
		"username":     sess.username,
	}
	if truncated {
		fields["truncated"] = true
	}
	m.emitRequestEvent(sess, think, now, fields)

	sess.msgCount++
	queueID := fmt.Sprintf("%08X%02X", now.Unix()&0xffffffff, sess.msgCount&0xff)
	sess.resetTx()
	if err := writeLine(conn, fmt.Sprintf("250 2.0.0 Ok: queued as %s", queueID)); err != nil {
		return true
	}
	return false
}

func (m *Module) emitRequestEvent(sess *smtpSession, think time.Duration, now time.Time, fields map[string]any) {
	if m.deps == nil || m.deps.Sink == nil {
		return
	}
	m.deps.Sink.Emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "request",
		CampaignID:    sess.campaignID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "smtp",
		Module:        "smtp",
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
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

func splitSMTPCommand(line string) (string, string) {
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

// parseEnvelopeParam extracts the address from "FROM:<addr> [params]" or "TO:<addr> [params]".
func parseEnvelopeParam(arg, keyword string) (string, bool) {
	arg = strings.TrimSpace(arg)
	colon := strings.IndexByte(arg, ':')
	if colon < 0 {
		return "", false
	}
	lhs := strings.ToUpper(strings.TrimSpace(arg[:colon]))
	if lhs != keyword {
		return "", false
	}
	rhs := strings.TrimSpace(arg[colon+1:])
	if rhs == "" {
		return "", true
	}
	if strings.HasPrefix(rhs, "<") {
		end := strings.IndexByte(rhs, '>')
		if end >= 1 {
			return strings.TrimSpace(rhs[1:end]), true
		}
		return strings.Trim(rhs, "<> "), true
	}
	// Bare address, stop at first whitespace (ESMTP parameters).
	if sp := strings.IndexAny(rhs, " \t"); sp >= 0 {
		rhs = rhs[:sp]
	}
	return strings.TrimSpace(rhs), true
}

func parseMessageSummary(raw string) (subject, bodyPreview string) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	headerPart, bodyPart, hasSep := strings.Cut(normalized, "\n\n")
	if !hasSep {
		bodyPart = ""
	}
	for _, line := range strings.Split(headerPart, "\n") {
		if len(line) >= 8 && strings.EqualFold(line[:8], "Subject:") {
			subject = strings.TrimSpace(line[8:])
			if len(subject) > 512 {
				subject = subject[:512]
			}
			break
		}
	}
	bodyPreview = strings.TrimSpace(bodyPart)
	if !hasSep && subject == "" {
		// Message had no header/body separator; treat raw content as preview.
		bodyPreview = strings.TrimSpace(normalized)
	}
	if len(bodyPreview) > maxBodyPreviewBytes {
		bodyPreview = bodyPreview[:maxBodyPreviewBytes]
	}
	return subject, bodyPreview
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if len(s) > 256 {
		s = s[:256]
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
