package sshproto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/vfs"
)

const (
	defaultPort           = 2222
	defaultServerVersion  = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	defaultMaxSessionDur  = 10 * time.Minute
	maxAuthTries          = 6
	maxCastBytes          = 512 * 1024
	maxStoredCmdOutput    = 16 * 1024
	maxShellLineLen       = 16 * 1024
	usdPerO200kToken      = 2.50 / 1_000_000.0
	defaultTerminalWidth  = 80
	defaultTerminalHeight = 24
	ipAuthTTL             = 30 * time.Minute
	maxIPAuthEntries      = 8192
)

type ipAuthEntry struct {
	tries    int
	lastSeen time.Time
}

// OpenSSH-aligned algorithm preference order to counter HASSH fingerprinting (DESIGN.md 10.9).
var (
	sshKeyExchanges = []string{
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"diffie-hellman-group14-sha256",
	}
	sshCiphers = []string{
		"chacha20-poly1305@openssh.com",
		"aes128-ctr",
		"aes192-ctr",
		"aes256-ctr",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
	}
	sshMACs = []string{
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-512",
	}
)

// Module implements a dual-mode SSH honeypot (Endlessh pre-auth tarpit + Cowrie-style VFS shell).
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu             sync.RWMutex
	addr           string
	fallbackSigner ssh.Signer
	sessionSeq     atomic.Int64
	ipAuthMu       sync.Mutex
	ipAuthTries    map[string]ipAuthEntry
}

func (m *Module) nextIPAuthAttempt(ipHash string, now time.Time) int {
	if ipHash == "" {
		return 1
	}
	m.ipAuthMu.Lock()
	defer m.ipAuthMu.Unlock()
	if m.ipAuthTries == nil {
		m.ipAuthTries = make(map[string]ipAuthEntry)
	}
	// Periodic prune when map grows large.
	if len(m.ipAuthTries) >= maxIPAuthEntries {
		cutoff := now.Add(-ipAuthTTL)
		for k, v := range m.ipAuthTries {
			if v.lastSeen.Before(cutoff) {
				delete(m.ipAuthTries, k)
			}
		}
		if len(m.ipAuthTries) >= maxIPAuthEntries {
			// Evict all stale-ish state safely to keep memory strictly bounded.
			clear(m.ipAuthTries)
		}
	}
	entry := m.ipAuthTries[ipHash]
	if !entry.lastSeen.IsZero() && now.Sub(entry.lastSeen) > ipAuthTTL {
		entry.tries = 0
	}
	entry.tries++
	entry.lastSeen = now
	m.ipAuthTries[ipHash] = entry
	return entry.tries
}

// New constructs an SSH module implementing app.Module.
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
func (m *Module) Name() string { return "ssh" }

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

func (m *Module) serverVersion() string {
	if m.deps != nil && m.deps.Identity != nil && strings.TrimSpace(m.deps.Identity.SSHServerVersion) != "" {
		return strings.TrimSpace(m.deps.Identity.SSHServerVersion)
	}
	return defaultServerVersion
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

func (m *Module) authMode() string {
	mode := strings.TrimSpace(m.mc.AuthMode)
	if mode == "" {
		return config.AuthModeAcceptRootAny
	}
	return mode
}

func (m *Module) fakeFailures() int {
	if m.mc.FakeFailuresBeforeAccept < 0 {
		return 0
	}
	return m.mc.FakeFailuresBeforeAccept
}

func (m *Module) hostSigners() ([]ssh.Signer, error) {
	if m.deps != nil && m.deps.Identity != nil && len(m.deps.Identity.SSHSigners) > 0 {
		return m.deps.Identity.SSHSigners, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fallbackSigner != nil {
		return []ssh.Signer{m.fallbackSigner}, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ssh: generate fallback host key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("ssh: create fallback signer: %w", err)
	}
	m.fallbackSigner = signer
	return []ssh.Signer{signer}, nil
}

// Start binds the TCP listener, wraps it with connection limits, and serves SSH connections
// until ctx is cancelled or a fatal listener error occurs.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("ssh: listen %s: %w", m.listenAddr(), err)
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

type sshSession struct {
	mu sync.Mutex

	id          string
	campSeed    string
	campaignID  string
	ipHash      string
	rawIP       string
	username      string
	password      string
	authType      string
	honeyCredID   string
	clientVersion string
	actorClass    string
	authTries   int
	authed      bool
	hasCred     bool
	cred        honeycreds.Cred

	startedAt   time.Time
	lastCmdAt   time.Time
	vfs         *vfs.Session
	castBuf     bytes.Buffer
	castRec     *forensics.CastRecorder
	termWidth   int
	termHeight  int
	termType    string
	ptyReq      bool
	envVars     map[string]string
	subsystems  []string
	cmds        []forensics.CommandRecord
	totalTokens core.TokenCounts
	estUSD      float64
}

func (s *sshSession) ensureCastLocked(title string) *forensics.CastRecorder {
	if s.castRec == nil {
		w := s.termWidth
		if w <= 0 {
			w = defaultTerminalWidth
		}
		h := s.termHeight
		if h <= 0 {
			h = defaultTerminalHeight
		}
		s.castRec = forensics.NewCastRecorder(&s.castBuf, w, h, title, maxCastBytes)
	}
	return s.castRec
}

// ServeConn handles a single incoming SSH connection (exported for direct integration tests).
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	telemetry.AddActiveConn("ssh", 1)
	defer telemetry.AddActiveConn("ssh", -1)

	now := time.Now().UTC()
	connCtx, cancel := context.WithTimeout(ctx, m.maxSessionDuration())
	defer cancel()

	// Unblock any pending read/write immediately when connCtx ends.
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
	sessID := fmt.Sprintf("ssh_%s_%d_%d", shortIP, now.Unix(), seq)
	campSeed := "ssh:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	// Pre-auth Endlessh tarpit check for mass scanners or explicit tarpit mode.
	forceTarpit := strings.EqualFold(m.mc.AuthMode, "endlessh") || strings.EqualFold(m.mc.AuthMode, "tarpit")
	isScanner := m.deps != nil && m.deps.Tracker != nil && m.deps.Tracker.IsMassScanner(ipHash)
	if forceTarpit || isScanner {
		m.emitEvent(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "auth",
			CampaignID:    campID,
			SessionID:     sessID,
			SrcIPHash:     ipHash,
			SrcIP:         rawIP,
			Protocol:      "ssh",
			Module:        "ssh",
			Persona:       m.persona(),
			ActorClass:    "scanner",
			Fields: map[string]any{
				"mode":      "endlessh",
				"auth_type": "endlessh",
				"result":    "tarpit",
			},
		})
		if m.deps != nil && m.deps.Tarpit != nil {
			m.deps.Tarpit.Endlessh(connCtx, conn)
		}
		reason := "rate_limit"
		if errors.Is(connCtx.Err(), context.DeadlineExceeded) {
			reason = "timeout"
		}
		telemetry.IncClientAbort("ssh", reason)
		return
	}

	if m.deps != nil && m.deps.Tracker != nil {
		m.deps.Tracker.Observe(ipHash, now)
	}

	sess := &sshSession{
		id:         sessID,
		campSeed:   campSeed,
		campaignID: campID,
		ipHash:     ipHash,
		rawIP:      rawIP,
		actorClass: "unknown",
		startedAt:  now,
		termWidth:  defaultTerminalWidth,
		termHeight: defaultTerminalHeight,
	}

	serverCfg, err := m.buildServerConfig(sess)
	if err != nil {
		if m.deps != nil && m.deps.Log != nil {
			m.deps.Log.Error("ssh server config failed", "err", err)
		}
		return
	}

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, serverCfg)
	if err != nil {
		reason := "rst"
		if errors.Is(connCtx.Err(), context.DeadlineExceeded) {
			reason = "timeout"
		}
		telemetry.IncClientAbort("ssh", reason)
		return
	}
	defer sshConn.Close()

	// Ensure sshConn closes on context cancellation too.
	sshDone := make(chan struct{})
	defer close(sshDone)
	go func() {
		select {
		case <-connCtx.Done():
			_ = sshConn.Close()
		case <-sshDone:
		}
	}()

	go ssh.DiscardRequests(reqs)

	sess.mu.Lock()
	if sess.username == "" {
		sess.username = sshConn.User()
	}
	if sess.clientVersion == "" {
		sess.clientVersion = string(sshConn.ClientVersion())
	}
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
		Protocol:     "ssh",
	})
	sess.mu.Unlock()

	var chanWG sync.WaitGroup
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			m.emitEvent(telemetry.Event{
				TS:            time.Now().UTC(),
				SchemaVersion: telemetry.SchemaVersion,
				Type:          "intent",
				CampaignID:    sess.campaignID,
				SessionID:     sess.id,
				SrcIPHash:     sess.ipHash,
				SrcIP:         sess.rawIP,
				Protocol:      "ssh",
				Module:        "ssh",
				Persona:       m.persona(),
				ActorClass:    sess.actorClass,
				Fields: map[string]any{
					"kind":           "ssh_channel_" + newChan.ChannelType(),
					"channel_type":   newChan.ChannelType(),
					"extra_data_len": len(newChan.ExtraData()),
					"client_version": telemetry.TruncateValue(sess.clientVersion, 256),
					"username":       sess.username,
				},
			})
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		chanWG.Add(1)
		go func() {
			defer chanWG.Done()
			m.handleSessionChannel(connCtx, sess, ch, requests)
		}()
	}
	chanWG.Wait()

	m.finalizeSession(sess, time.Now().UTC())
}

func (m *Module) buildServerConfig(sess *sshSession) (*ssh.ServerConfig, error) {
	signers, err := m.hostSigners()
	if err != nil {
		return nil, err
	}

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: append([]string(nil), sshKeyExchanges...),
			Ciphers:      append([]string(nil), sshCiphers...),
			MACs:         append([]string(nil), sshMACs...),
		},
		ServerVersion:     m.serverVersion(),
		MaxAuthTries:      maxAuthTries,
		PasswordCallback:  m.makePasswordCallback(sess),
		PublicKeyCallback: m.makePublicKeyCallback(sess),
	}
	for _, s := range signers {
		cfg.AddHostKey(s)
	}
	return cfg, nil
}

func (m *Module) makePasswordCallback(sess *sshSession) func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
	return func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		user := meta.User()
		pass := string(password)
		now := time.Now().UTC()

		// Always check cross-protocol honey credentials first regardless of auth_mode or fake_failures.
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
			if cv := string(meta.ClientVersion()); cv != "" {
				sess.clientVersion = cv
			}
			campID := sess.campaignID
			sess.mu.Unlock()

			if m.deps != nil && m.deps.Creds != nil {
				m.deps.Creds.Redeem(cred, "ssh", sess.ipHash, sess.id)
			}
			telemetry.IncAuthAttempt("ssh", "honey_cred", "accepted")
			m.emitAuthEvent(now, campID, sess.id, sess.ipHash, sess.rawIP, user, pass, "honey_cred", "honey_cred", "accepted", "", string(meta.ClientVersion()), &cred, "ai_agent")

			return &ssh.Permissions{
				Extensions: map[string]string{
					"auth_type": "honey_cred",
					"username":  user,
					"cred_id":   cred.ID,
				},
			}, nil
		}

		userClass := classifyUsername(user)
		authType := "root_any"
		fakeFailLimit := m.fakeFailures()

		sess.mu.Lock()
		sess.authTries++
		campID := sess.campaignID
		actorClass := sess.actorClass
		ipHash := sess.ipHash
		sess.mu.Unlock()

		// Count fake_failures across reconnects per IP so bots that open 1 TCP connection
		// per password attempt still get accepted into the VFS shell.
		attempt := m.nextIPAuthAttempt(ipHash, now)

		// Respect fake_failures_before_accept for non-honey-cred logins.
		if attempt <= fakeFailLimit {
			telemetry.IncAuthAttempt("ssh", userClass, "fake_fail")
			m.emitAuthEvent(now, campID, sess.id, sess.ipHash, sess.rawIP, user, pass, authType, userClass, "fake_fail", "", string(meta.ClientVersion()), nil, actorClass)
			return nil, errors.New("permission denied")
		}

		// Both accept_root_any (default) and honey_creds_priority (fallback) accept after fake_failures.
		_ = m.authMode()
		sess.mu.Lock()
		sess.username = user
		sess.password = pass
		sess.authType = authType
		sess.authed = true
		if cv := string(meta.ClientVersion()); cv != "" {
			sess.clientVersion = cv
		}
		sess.mu.Unlock()

		telemetry.IncAuthAttempt("ssh", userClass, "accepted")
		m.emitAuthEvent(now, campID, sess.id, sess.ipHash, sess.rawIP, user, pass, authType, userClass, "accepted", "", string(meta.ClientVersion()), nil, actorClass)

		return &ssh.Permissions{
			Extensions: map[string]string{
				"auth_type": authType,
				"username":  user,
			},
		}, nil
	}
}

func (m *Module) makePublicKeyCallback(sess *sshSession) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
	return func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		user := meta.User()
		userClass := classifyUsername(user)
		fp := ssh.FingerprintSHA256(key)
		now := time.Now().UTC()

		sess.mu.Lock()
		campID := sess.campaignID
		actorClass := sess.actorClass
		sess.mu.Unlock()

		telemetry.IncAuthAttempt("ssh", userClass, "fake_fail")

		fields := map[string]any{
			"auth_type":       "pubkey",
			"username":        user,
			"username_class":  userClass,
			"key_fingerprint": fp,
			"key_type":        key.Type(),
			"result":          "fake_fail",
		}
		if cv := string(meta.ClientVersion()); cv != "" {
			fields["client_version"] = telemetry.TruncateValue(cv, 256)
		}
		m.emitEvent(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "auth",
			CampaignID:    campID,
			SessionID:     sess.id,
			SrcIPHash:     sess.ipHash,
			SrcIP:         sess.rawIP,
			Protocol:      "ssh",
			Module:        "ssh",
			Persona:       m.persona(),
			ActorClass:    actorClass,
			Fields:        fields,
		})

		// Reject pubkey to encourage clients to fall back to password auth for credential harvesting.
		return nil, errors.New("publickey authentication rejected")
	}
}

func (m *Module) emitAuthEvent(
	ts time.Time,
	campaignID, sessionID, ipHash, rawIP, user, pass, authType, userClass, result, keyFP, clientVersion string,
	cred *honeycreds.Cred,
	actorClass string,
) {
	fields := map[string]any{
		"auth_type":      authType,
		"username":       user,
		"username_class": userClass,
		"result":         result,
	}
	if clientVersion != "" {
		fields["client_version"] = telemetry.TruncateValue(clientVersion, 256)
	}
	if keyFP != "" {
		fields["key_fingerprint"] = keyFP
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
		Protocol:      "ssh",
		Module:        "ssh",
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
