package heralding

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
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
	defaultReadTimeout  = 15 * time.Second
	defaultWriteTimeout = 10 * time.Second
	defaultMaxConnDur   = 2 * time.Minute
	maxLineBytes        = 4096
	maxCommandsPerConn  = 64
)

var (
	subprotoOrder = []string{"pop3", "imap", "vnc", "socks5"}
	defaultPorts  = []int{1110, 1143, 5900, 1080}
)

// Module implements lightweight Heralding-style credential harvesters for
// POP3, IMAP, VNC (RFB 003.008), and Socks5 (RFC 1928 + RFC 1929).
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig

	mu         sync.RWMutex
	addrs      map[string]string
	sessionSeq atomic.Int64
}

// New constructs a Heralding multi-protocol auth harvester module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	return &Module{
		deps:  d,
		mc:    mc,
		addrs: make(map[string]string),
	}
}

// Name returns the module identifier.
func (m *Module) Name() string { return "heralding" }

// Addrs returns a snapshot map of subprotocol ("pop3", "imap", "vnc", "socks5")
// to its bound listener address.
func (m *Module) Addrs() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.addrs))
	for k, v := range m.addrs {
		out[k] = v
	}
	return out
}

func (m *Module) setAddr(proto, addr string) {
	m.mu.Lock()
	m.addrs[proto] = addr
	m.mu.Unlock()
}

func (m *Module) listenAddr(port int) string {
	bind := strings.TrimSpace(m.mc.Bind)
	if bind == "" {
		return fmt.Sprintf(":%d", port)
	}
	if host, _, err := net.SplitHostPort(bind); err == nil {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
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

func (m *Module) maxConnDuration() time.Duration {
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.HTTP > 0 {
		if m.deps.Cfg.Limits.MaxConnectionDuration.HTTP > defaultMaxConnDur {
			return m.deps.Cfg.Limits.MaxConnectionDuration.HTTP
		}
	}
	return defaultMaxConnDur
}

func (m *Module) hashIP(ip string, now time.Time) string {
	if m.deps != nil && m.deps.Seeder != nil {
		return m.deps.Seeder.IPHash(ip, now)
	}
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:8])
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

type connMeta struct {
	subproto   string
	rawIP      string
	ipHash     string
	sessionID  string
	campaignID string
	startedAt  time.Time
}

func (m *Module) newConnMeta(subproto string, conn net.Conn) *connMeta {
	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionSeq.Add(1)
	shortIP := ipHash
	if len(shortIP) > 8 {
		shortIP = shortIP[:8]
	}
	sessID := fmt.Sprintf("%s_%s_%d_%d", subproto, shortIP, now.Unix(), seq)
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, subproto+":"+ipHash)
	}
	return &connMeta{
		subproto:   subproto,
		rawIP:      rawIP,
		ipHash:     ipHash,
		sessionID:  sessID,
		campaignID: campID,
		startedAt:  now,
	}
}

// Start binds listeners for configured subprotocols (defaulting to POP3, IMAP, VNC, Socks5)
// and serves incoming connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	ports := m.mc.Ports
	if len(ports) == 0 {
		ports = defaultPorts
	}

	type listenerSpec struct {
		proto string
		ln    net.Listener
		serve func(context.Context, net.Conn)
	}

	handlers := map[string]func(context.Context, net.Conn){
		"pop3":   m.ServePOP3,
		"imap":   m.ServeIMAP,
		"vnc":    m.ServeVNC,
		"socks5": m.ServeSocks5,
	}

	lc := net.ListenConfig{}
	specs := make([]listenerSpec, 0, len(ports))
	for i := 0; i < len(ports) && i < len(subprotoOrder); i++ {
		proto := subprotoOrder[i]
		addr := m.listenAddr(ports[i])
		rawLn, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			for _, s := range specs {
				_ = s.ln.Close()
			}
			return fmt.Errorf("heralding: listen %s on %s: %w", proto, addr, err)
		}
		m.setAddr(proto, rawLn.Addr().String())

		ln := rawLn
		if m.deps != nil && m.deps.Limits != nil {
			ln = m.deps.Limits.WrapListener(rawLn, false)
		}
		specs = append(specs, listenerSpec{
			proto: proto,
			ln:    ln,
			serve: handlers[proto],
		})
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			for _, s := range specs {
				_ = s.ln.Close()
			}
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	for _, spec := range specs {
		s := spec
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := s.ln.Accept()
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					s.serve(ctx, c)
				}(conn)
			}
		}()
	}

	<-ctx.Done()
	close(stopDone)
	for _, s := range specs {
		_ = s.ln.Close()
	}
	wg.Wait()
	return nil
}

// recordAuth checks honey-creds, increments auth metrics, and emits an "auth" telemetry event.
func (m *Module) recordAuth(meta *connMeta, user, pass, result string, extraFields map[string]any) bool {
	now := time.Now().UTC()

	var (
		cred    honeycreds.Cred
		matched bool
	)
	if m.deps != nil && m.deps.Creds != nil {
		if user != "" && pass != "" {
			cred, matched = m.deps.Creds.Verify(user, pass)
		}
		if !matched && pass != "" {
			cred, matched = m.deps.Creds.LookupByPassword(pass)
		}
	}

	authType := "password"
	userClass := classifyUsername(user)
	actorClass := "unknown"
	if matched {
		authType = "honey_cred"
		userClass = "honey_cred"
		actorClass = "ai_agent"
		if cred.Username == "" {
			cred.Username = user
		}
		m.deps.Creds.Redeem(cred, meta.subproto, meta.ipHash, meta.sessionID)
		if cred.CampaignID != "" {
			meta.campaignID = cred.CampaignID
		}
	}

	telemetry.IncAuthAttempt(meta.subproto, userClass, result)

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
	if matched && cred.ID != "" {
		fields["cred_id"] = cred.ID
	}
	for k, v := range extraFields {
		fields[k] = v
	}

	m.emitEvent(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "auth",
		CampaignID:    meta.campaignID,
		SessionID:     meta.sessionID,
		SrcIPHash:     meta.ipHash,
		SrcIP:         meta.rawIP,
		Protocol:      meta.subproto,
		Module:        "heralding",
		Persona:       m.persona(),
		ActorClass:    actorClass,
		Fields:        fields,
	})
	return matched
}

func (m *Module) watchCancel(ctx context.Context, conn net.Conn) (context.Context, func()) {
	connCtx, cancel := context.WithTimeout(ctx, m.maxConnDuration())
	done := make(chan struct{})
	go func() {
		select {
		case <-connCtx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return connCtx, func() {
		close(done)
		cancel()
	}
}

// ServePOP3 handles a single POP3 credential-harvesting connection.
func (m *Module) ServePOP3(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	telemetry.AddActiveConn("pop3", 1)
	defer telemetry.AddActiveConn("pop3", -1)

	connCtx, stopWatch := m.watchCancel(ctx, conn)
	defer stopWatch()

	meta := m.newConnMeta("pop3", conn)
	if err := writeWithDeadline(conn, "+OK Dovecot ready.\r\n"); err != nil {
		return
	}

	br := bufio.NewReaderSize(conn, maxLineBytes)
	var (
		pendingUser string
		authed      bool
	)

	for i := 0; i < maxCommandsPerConn; i++ {
		if connCtx.Err() != nil {
			return
		}
		line, err := readLineLimited(conn, br, defaultReadTimeout)
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}

		cmd, arg := splitFirstWord(line)
		switch strings.ToUpper(cmd) {
		case "CAPA":
			resp := "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nUSER\r\nIMPLEMENTATION Dovecot\r\n.\r\n"
			if err := writeWithDeadline(conn, resp); err != nil {
				return
			}
		case "USER":
			pendingUser = strings.TrimSpace(arg)
			if err := writeWithDeadline(conn, "+OK\r\n"); err != nil {
				return
			}
		case "PASS":
			if pendingUser == "" {
				if err := writeWithDeadline(conn, "-ERR No username given.\r\n"); err != nil {
					return
				}
				continue
			}
			m.recordAuth(meta, pendingUser, arg, "accepted", nil)
			authed = true
			if err := writeWithDeadline(conn, "+OK Logged in.\r\n"); err != nil {
				return
			}
		case "STAT":
			if !authed {
				if err := writeWithDeadline(conn, "-ERR Not authenticated.\r\n"); err != nil {
					return
				}
				continue
			}
			if err := writeWithDeadline(conn, "+OK 0 0\r\n"); err != nil {
				return
			}
		case "LIST":
			if !authed {
				if err := writeWithDeadline(conn, "-ERR Not authenticated.\r\n"); err != nil {
					return
				}
				continue
			}
			if err := writeWithDeadline(conn, "+OK 0 messages:\r\n.\r\n"); err != nil {
				return
			}
		case "NOOP", "RSET":
			if err := writeWithDeadline(conn, "+OK\r\n"); err != nil {
				return
			}
		case "QUIT":
			_ = writeWithDeadline(conn, "+OK Logging out.\r\n")
			return
		default:
			if err := writeWithDeadline(conn, "-ERR Unknown command.\r\n"); err != nil {
				return
			}
		}
	}
}

// ServeIMAP handles a single IMAP4rev1 credential-harvesting connection.
func (m *Module) ServeIMAP(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	telemetry.AddActiveConn("imap", 1)
	defer telemetry.AddActiveConn("imap", -1)

	connCtx, stopWatch := m.watchCancel(ctx, conn)
	defer stopWatch()

	meta := m.newConnMeta("imap", conn)
	if err := writeWithDeadline(conn, "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] Dovecot ready.\r\n"); err != nil {
		return
	}

	br := bufio.NewReaderSize(conn, maxLineBytes)
	for i := 0; i < maxCommandsPerConn; i++ {
		if connCtx.Err() != nil {
			return
		}
		line, err := readLineLimited(conn, br, defaultReadTimeout)
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}

		tag, rest := splitFirstWord(line)
		cmd, args := splitFirstWord(rest)
		if tag == "" || cmd == "" {
			if err := writeWithDeadline(conn, "* BAD Error in IMAP command received by server.\r\n"); err != nil {
				return
			}
			continue
		}

		switch strings.ToUpper(cmd) {
		case "CAPABILITY":
			resp := "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n" + tag + " OK Pre-login capabilities listed, post-login capabilities have more.\r\n"
			if err := writeWithDeadline(conn, resp); err != nil {
				return
			}
		case "LOGIN":
			user, pass, ok := parseIMAPLoginArgs(args)
			if !ok {
				if err := writeWithDeadline(conn, tag+" BAD Invalid LOGIN arguments.\r\n"); err != nil {
					return
				}
				continue
			}
			m.recordAuth(meta, user, pass, "accepted", nil)
			if err := writeWithDeadline(conn, tag+" OK [CAPABILITY IMAP4rev1] Logged in\r\n"); err != nil {
				return
			}
		case "NOOP":
			if err := writeWithDeadline(conn, tag+" OK NOOP completed\r\n"); err != nil {
				return
			}
		case "LOGOUT":
			_ = writeWithDeadline(conn, "* BYE Logging out\r\n"+tag+" OK Logout completed\r\n")
			return
		default:
			if err := writeWithDeadline(conn, tag+" BAD Error in IMAP command received by server.\r\n"); err != nil {
				return
			}
		}
	}
}

// ServeVNC handles a single VNC (RFB 003.008) credential-harvesting connection.
func (m *Module) ServeVNC(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	telemetry.AddActiveConn("vnc", 1)
	defer telemetry.AddActiveConn("vnc", -1)

	connCtx, stopWatch := m.watchCancel(ctx, conn)
	defer stopWatch()

	meta := m.newConnMeta("vnc", conn)

	// 1. ProtocolVersion handshake (12 bytes each way).
	if err := writeWithDeadline(conn, "RFB 003.008\n"); err != nil {
		return
	}
	clientVer := make([]byte, 12)
	if err := readFullWithDeadline(conn, clientVer, defaultReadTimeout); err != nil {
		return
	}
	if !strings.HasPrefix(string(clientVer), "RFB ") {
		return
	}
	if connCtx.Err() != nil {
		return
	}

	// 2. Security handshake: offer 1 security type: 2 (VNC Authentication).
	if err := writeBytesWithDeadline(conn, []byte{0x01, 0x02}); err != nil {
		return
	}
	secChoice := make([]byte, 1)
	if err := readFullWithDeadline(conn, secChoice, defaultReadTimeout); err != nil {
		return
	}
	if secChoice[0] != 0x02 {
		return
	}

	// 3. VNC Authentication: 16-byte random challenge -> 16-byte DES response.
	challenge := make([]byte, 16)
	if _, err := rand.Read(challenge); err != nil {
		return
	}
	if err := writeBytesWithDeadline(conn, challenge); err != nil {
		return
	}

	response := make([]byte, 16)
	if err := readFullWithDeadline(conn, response, defaultReadTimeout); err != nil {
		return
	}

	challengeHex := hex.EncodeToString(challenge)
	responseHex := hex.EncodeToString(response)

	extra := map[string]any{
		"client_version": strings.TrimSpace(string(clientVer)),
		"challenge_hex":  challengeHex,
	}
	if !m.maskPasswords() {
		extra["response_hex"] = responseHex
	}
	m.recordAuth(meta, "vnc", responseHex, "fake_fail", extra)

	// 4. SecurityResult: 1 (Failed) + RFB 3.8 failure reason string.
	const reason = "Authentication failed"
	failMsg := make([]byte, 8+len(reason))
	binary.BigEndian.PutUint32(failMsg[0:4], 1)
	binary.BigEndian.PutUint32(failMsg[4:8], uint32(len(reason)))
	copy(failMsg[8:], reason)
	_ = writeBytesWithDeadline(conn, failMsg)
}

// ServeSocks5 handles a single Socks5 (RFC 1928 + RFC 1929) credential and IOC harvester connection.
// It NEVER proxies or opens outbound connections; CONNECT requests are logged and refused with 0x05.
func (m *Module) ServeSocks5(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	telemetry.AddActiveConn("socks5", 1)
	defer telemetry.AddActiveConn("socks5", -1)

	connCtx, stopWatch := m.watchCancel(ctx, conn)
	defer stopWatch()

	meta := m.newConnMeta("socks5", conn)

	// 1. Greeting: VER(1) NMETHODS(1) METHODS(1..255)
	hdr := make([]byte, 2)
	if err := readFullWithDeadline(conn, hdr, defaultReadTimeout); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if err := readFullWithDeadline(conn, methods, defaultReadTimeout); err != nil {
		return
	}

	hasUserPass := false
	hasNoAuth := false
	for _, meth := range methods {
		if meth == 0x02 {
			hasUserPass = true
		} else if meth == 0x00 {
			hasNoAuth = true
		}
	}

	var authedUser string
	switch {
	case hasUserPass:
		if err := writeBytesWithDeadline(conn, []byte{0x05, 0x02}); err != nil {
			return
		}
		// RFC 1929 Username/Password subnegotiation: 0x01 <ulen> <user> <plen> <pass>
		authHdr := make([]byte, 2)
		if err := readFullWithDeadline(conn, authHdr, defaultReadTimeout); err != nil {
			return
		}
		if authHdr[0] != 0x01 {
			_ = writeBytesWithDeadline(conn, []byte{0x01, 0x01})
			return
		}
		userBuf := make([]byte, int(authHdr[1]))
		if len(userBuf) > 0 {
			if err := readFullWithDeadline(conn, userBuf, defaultReadTimeout); err != nil {
				return
			}
		}
		plenBuf := make([]byte, 1)
		if err := readFullWithDeadline(conn, plenBuf, defaultReadTimeout); err != nil {
			return
		}
		passBuf := make([]byte, int(plenBuf[0]))
		if len(passBuf) > 0 {
			if err := readFullWithDeadline(conn, passBuf, defaultReadTimeout); err != nil {
				return
			}
		}

		user := string(userBuf)
		pass := string(passBuf)
		authedUser = user
		m.recordAuth(meta, user, pass, "accepted", nil)

		// Return 0x01 0x00 (success) so client proceeds to send CONNECT target IOC.
		if err := writeBytesWithDeadline(conn, []byte{0x01, 0x00}); err != nil {
			return
		}
	case hasNoAuth:
		if err := writeBytesWithDeadline(conn, []byte{0x05, 0x00}); err != nil {
			return
		}
	default:
		_ = writeBytesWithDeadline(conn, []byte{0x05, 0xFF})
		return
	}

	if connCtx.Err() != nil {
		return
	}

	// 2. Socks5 Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	reqHdr := make([]byte, 4)
	if err := readFullWithDeadline(conn, reqHdr, defaultReadTimeout); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}

	cmdByte := reqHdr[1]
	atyp := reqHdr[3]
	var dstHost string
	switch atyp {
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if err := readFullWithDeadline(conn, addr, defaultReadTimeout); err != nil {
			return
		}
		dstHost = net.IP(addr).String()
	case 0x03: // Domain name
		lenBuf := make([]byte, 1)
		if err := readFullWithDeadline(conn, lenBuf, defaultReadTimeout); err != nil {
			return
		}
		dom := make([]byte, int(lenBuf[0]))
		if len(dom) > 0 {
			if err := readFullWithDeadline(conn, dom, defaultReadTimeout); err != nil {
				return
			}
		}
		dstHost = string(dom)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if err := readFullWithDeadline(conn, addr, defaultReadTimeout); err != nil {
			return
		}
		dstHost = net.IP(addr).String()
	default:
		// 0x08 = Address type not supported
		_ = writeBytesWithDeadline(conn, []byte{0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}

	portBuf := make([]byte, 2)
	if err := readFullWithDeadline(conn, portBuf, defaultReadTimeout); err != nil {
		return
	}
	dstPort := int(binary.BigEndian.Uint16(portBuf))
	target := net.JoinHostPort(dstHost, strconv.Itoa(dstPort))

	cmdName := socks5CmdName(cmdByte)
	m.emitEvent(telemetry.Event{
		TS:            time.Now().UTC(),
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "request",
		CampaignID:    meta.campaignID,
		SessionID:     meta.sessionID,
		SrcIPHash:     meta.ipHash,
		SrcIP:         meta.rawIP,
		Protocol:      "socks5",
		Module:        "heralding",
		Persona:       m.persona(),
		Fields: map[string]any{
			"cmd":      cmdName,
			"dst_host": dstHost,
			"dst_port": dstPort,
			"target":   target,
			"username": authedUser,
			"ioc":      target,
		},
	})

	// Always refuse connection (0x05 = Connection refused); never proxy traffic.
	_ = writeBytesWithDeadline(conn, []byte{0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
}

func socks5CmdName(cmd byte) string {
	switch cmd {
	case 0x01:
		return "CONNECT"
	case 0x02:
		return "BIND"
	case 0x03:
		return "UDP_ASSOCIATE"
	default:
		return fmt.Sprintf("0x%02x", cmd)
	}
}

func writeWithDeadline(conn net.Conn, s string) error {
	_ = conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout))
	_, err := io.WriteString(conn, s)
	return err
}

func writeBytesWithDeadline(conn net.Conn, b []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout))
	_, err := conn.Write(b)
	return err
}

func readFullWithDeadline(conn net.Conn, buf []byte, timeout time.Duration) error {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	_, err := io.ReadFull(conn, buf)
	return err
}

func readLineLimited(conn net.Conn, br *bufio.Reader, timeout time.Duration) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var sb strings.Builder
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if sb.Len()+len(frag) > maxLineBytes {
				return "", errors.New("line too long")
			}
			sb.Write(frag)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && sb.Len() > 0 {
				return sb.String(), nil
			}
			return "", err
		}
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

func splitFirstWord(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimLeft(s[idx+1:], " \t")
}

// parseIMAPLoginArgs parses two IMAP astring arguments (quoted or unquoted).
func parseIMAPLoginArgs(s string) (string, string, bool) {
	u, rest, ok := parseIMAPToken(s)
	if !ok {
		return "", "", false
	}
	p, _, ok := parseIMAPToken(rest)
	if !ok {
		return "", "", false
	}
	return u, p, true
}

func parseIMAPToken(s string) (string, string, bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		var sb strings.Builder
		escaped := false
		for i := 1; i < len(s); i++ {
			c := s[i]
			if escaped {
				sb.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				return sb.String(), strings.TrimLeft(s[i+1:], " \t"), true
			}
			sb.WriteByte(c)
		}
		return "", "", false
	}
	tok, rest := splitFirstWord(s)
	if tok == "" {
		return "", "", false
	}
	return tok, rest, true
}

func classifyUsername(user string) string {
	u := strings.ToLower(strings.TrimSpace(user))
	switch u {
	case "root":
		return "root"
	case "admin", "administrator", "postmaster", "mail", "info":
		return "admin"
	default:
		return "other"
	}
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}
