package redis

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
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	defaultPort          = 6379
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	maxLoggedCmdBytes    = 4096
	usdPerO200kToken     = 2.50 / 1_000_000.0
)

// Module implements a stateless RESP2/RESP3 Redis honeypot emulator.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	keys     []string
	keyTypes map[string]string
	baseCfg  map[string]string

	mu       sync.RWMutex
	addr     string
	active   atomic.Int64
	nextID   atomic.Int64
	sessionN atomic.Int64
}

// New constructs a Redis emulator module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 {
		port = defaultPort
	}
	var seeder *core.Seeder
	if d != nil {
		seeder = d.Seeder
	}
	keys, types := buildKeyspace(seeder)
	return &Module{
		deps:     d,
		mc:       mc,
		port:     port,
		keys:     keys,
		keyTypes: types,
		baseCfg:  defaultConfigMap(port),
	}
}

// Name returns the module name.
func (m *Module) Name() string { return "redis" }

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

func (m *Module) maskPasswords() bool {
	return m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Privacy.MaskPasswords
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

// Start binds the TCP listener and serves RESP2/RESP3 connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("redis: listen %s: %w", m.listenAddr(), err)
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
	clientID   int64
	clientName string
	proto      int
	db         int
	ipHash     string
	rawIP      string
	campSeed   string
	campaignID string
	actorClass string
	username   string
	authType   string
	authed     bool
	cfg        map[string]string
	startedAt  time.Time
}

// ServeConn handles a single Redis client connection (also used directly in tests via net.Pipe).
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	m.active.Add(1)
	telemetry.AddActiveConn("redis", 1)
	defer func() {
		m.active.Add(-1)
		telemetry.AddActiveConn("redis", -1)
	}()

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	clientID := m.nextID.Add(1)
	sessSeq := m.sessionN.Add(1)
	sessID := fmt.Sprintf("redis_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), sessSeq)
	campSeed := "redis:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	cfgCopy := make(map[string]string, len(m.baseCfg))
	for k, v := range m.baseCfg {
		cfgCopy[k] = v
	}

	sess := &session{
		id:         sessID,
		clientID:   clientID,
		proto:      2,
		ipHash:     ipHash,
		rawIP:      rawIP,
		campSeed:   campSeed,
		campaignID: campID,
		actorClass: "unknown",
		username:   "default",
		cfg:        cfgCopy,
		startedAt:  now,
	}

	maxEnd := now.Add(m.maxSessionDuration())
	br := bufio.NewReaderSize(conn, 8192)
	bw := newRESPWriter(conn)

	// Close conn immediately when context is cancelled while blocked in Read.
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
			telemetry.IncClientAbort("redis", "timeout")
			return
		}
		deadline := curTime.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		args, err := ParseCommand(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort("redis", "timeout")
				return
			}
			bw.writeError("ERR " + err.Error())
			_ = bw.flush()
			return
		}
		if len(args) == 0 {
			continue
		}

		cmdTime := time.Now().UTC()
		think := time.Duration(0)
		if m.deps != nil && m.deps.Tracker != nil {
			think = m.deps.Tracker.Observe(sess.ipHash, cmdTime)
			if think > 0 {
				telemetry.ObserveThinkTime("redis", think.Seconds())
			}
		}

		bw.resetCount()
		_ = conn.SetWriteDeadline(cmdTime.Add(30 * time.Second))

		tokens, shouldClose := m.dispatch(sess, args, bw, cmdTime)
		_ = bw.flush()

		m.recordCommand(sess, args, think, bw.count(), tokens, cmdTime)

		if shouldClose || bw.err != nil {
			return
		}
	}
}

func (m *Module) dispatch(sess *session, args []string, w *respWriter, now time.Time) (core.TokenCounts, bool) {
	cmd := strings.ToUpper(args[0])
	var tokens core.TokenCounts

	switch cmd {
	case "PING":
		if len(args) == 1 {
			w.writeSimple("PONG")
		} else if len(args) == 2 {
			w.writeBulk(args[1])
		} else {
			w.writeError("ERR wrong number of arguments for 'ping' command")
		}

	case "ECHO":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'echo' command")
		} else {
			w.writeBulk(args[1])
		}

	case "HELLO":
		m.handleHello(sess, args[1:], w, now)

	case "AUTH":
		if len(args) == 2 {
			m.handleAuth(sess, "default", args[1], false, now)
			w.writeSimple("OK")
		} else if len(args) == 3 {
			m.handleAuth(sess, args[1], args[2], true, now)
			w.writeSimple("OK")
		} else {
			w.writeError("ERR wrong number of arguments for 'auth' command")
		}

	case "INFO":
		section := ""
		if len(args) >= 2 {
			section = args[1]
		}
		info := buildInfo(m.seeder(), m.identity(), m.port, len(m.keys), m.active.Load(), section)
		w.writeBulk(info)
		tokens = estimateTextTokens(len(info))

	case "DBSIZE":
		w.writeInt(int64(len(m.keys)))

	case "KEYS":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'keys' command")
			break
		}
		pat := args[1]
		matched := make([]string, 0, min(len(m.keys), 64))
		for _, k := range m.keys {
			if matchGlob(pat, k) {
				matched = append(matched, k)
			}
		}
		w.writeStringArray(matched)
		tokens = estimateSliceTokens(matched)

	case "SCAN":
		tokens = m.handleScan(args[1:], w)

	case "GET":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'get' command")
			break
		}
		doc := m.generateKeyJSON(sess, args[1])
		w.writeBulkBytes(doc.Body)
		tokens = doc.Tokens

	case "MGET":
		if len(args) < 2 {
			w.writeError("ERR wrong number of arguments for 'mget' command")
			break
		}
		limit := min(len(args)-1, 16)
		w.writeArrayHeader(len(args) - 1)
		for i := 1; i < len(args); i++ {
			if i <= limit {
				doc := m.generateKeyJSON(sess, args[i])
				w.writeBulkBytes(doc.Body)
				tokens.Add(doc.Tokens)
			} else {
				w.writeNull(sess.proto)
			}
		}

	case "HGETALL":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'hgetall' command")
			break
		}
		key := args[1]
		var credUser, credPass string
		if isSensitiveKey(key) && m.deps != nil && m.deps.Creds != nil {
			c := m.deps.Creds.Issue(sess.campSeed, sess.ipHash, "redis")
			credUser = c.Username
			credPass = c.Password
		}
		fields := buildHashFields(m.seeder(), key, credUser, credPass)
		if sess.proto >= 3 {
			w.writeMapHeader(len(fields)/2, sess.proto)
			for _, f := range fields {
				w.writeBulk(f)
			}
		} else {
			w.writeStringArray(fields)
		}
		tokens = estimateSliceTokens(fields)

	case "TYPE":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'type' command")
			break
		}
		w.writeSimple(resolveKeyType(args[1], m.keyTypes))

	case "CONFIG":
		m.handleConfig(sess, args[1:], w)

	case "SAVE":
		w.writeSimple("OK")

	case "BGSAVE":
		w.writeSimple("Background saving started")

	case "SLAVEOF", "REPLICAOF":
		if len(args) != 3 {
			w.writeError("ERR wrong number of arguments for '" + strings.ToLower(cmd) + "' command")
		} else {
			w.writeSimple("OK")
		}

	case "MODULE":
		if len(args) >= 2 && strings.EqualFold(args[1], "LIST") {
			w.writeArrayHeader(0)
		} else if len(args) >= 2 && strings.EqualFold(args[1], "LOAD") {
			w.writeError("ERR Error loading the extension. Please check the server logs.")
		} else {
			w.writeError("ERR Unknown subcommand or wrong number of arguments for 'module'.")
		}

	case "FLUSHALL", "FLUSHDB", "SWAPDB":
		w.writeSimple("OK")

	case "SET":
		if len(args) < 3 {
			w.writeError("ERR wrong number of arguments for 'set' command")
		} else {
			w.writeSimple("OK")
		}

	case "SELECT":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'select' command")
			break
		}
		idx, err := strconv.Atoi(args[1])
		if err != nil || idx < 0 || idx > 15 {
			w.writeError("ERR DB index is out of range")
			break
		}
		sess.db = idx
		w.writeSimple("OK")

	case "CLIENT":
		m.handleClient(sess, args[1:], w)

	case "COMMAND":
		m.handleCommandMeta(args[1:], w)

	case "ROLE":
		w.writeArrayHeader(3)
		w.writeBulk("master")
		w.writeInt(0)
		w.writeArrayHeader(0)

	case "TIME":
		t := now.UTC()
		w.writeArrayHeader(2)
		w.writeBulk(strconv.FormatInt(t.Unix(), 10))
		w.writeBulk(strconv.Itoa(t.Nanosecond() / 1000))

	case "QUIT":
		w.writeSimple("OK")
		return tokens, true

	default:
		firstArgs := make([]string, 0, min(len(args)-1, 4))
		for i := 1; i < len(args) && i <= 4; i++ {
			firstArgs = append(firstArgs, fmt.Sprintf("'%s'", args[i]))
		}
		w.writeError(fmt.Sprintf("ERR unknown command '%s', with args beginning with: %s", args[0], strings.Join(firstArgs, " ")))
	}

	return tokens, false
}

func (m *Module) handleHello(sess *session, args []string, w *respWriter, now time.Time) {
	proto := sess.proto
	i := 0
	if i < len(args) {
		p, err := strconv.Atoi(args[i])
		if err != nil {
			w.writeError("ERR Protocol version is not an integer or out of range")
			return
		}
		if p != 2 && p != 3 {
			w.writeError("NOPROTO unsupported protocol version")
			return
		}
		proto = p
		i++
	}

	for i < len(args) {
		opt := strings.ToUpper(args[i])
		switch opt {
		case "AUTH":
			if i+2 >= len(args) {
				w.writeError("ERR Syntax error in HELLO option 'auth'")
				return
			}
			m.handleAuth(sess, args[i+1], args[i+2], true, now)
			i += 3
		case "SETNAME":
			if i+1 >= len(args) {
				w.writeError("ERR Syntax error in HELLO option 'setname'")
				return
			}
			sess.clientName = args[i+1]
			i += 2
		default:
			w.writeError(fmt.Sprintf("ERR Syntax error in HELLO option '%s'", args[i]))
			return
		}
	}

	sess.proto = proto
	w.writeMapHeader(7, proto)
	w.writeBulk("server")
	w.writeBulk("redis")
	w.writeBulk("version")
	w.writeBulk(redisVersion)
	w.writeBulk("proto")
	w.writeInt(int64(proto))
	w.writeBulk("id")
	w.writeInt(sess.clientID)
	w.writeBulk("mode")
	w.writeBulk("standalone")
	w.writeBulk("role")
	w.writeBulk("master")
	w.writeBulk("modules")
	w.writeArrayHeader(0)
}

func (m *Module) handleAuth(sess *session, user, pass string, hasUser bool, now time.Time) {
	var (
		cred    honeycreds.Cred
		matched bool
	)
	if m.deps != nil && m.deps.Creds != nil {
		if hasUser {
			cred, matched = m.deps.Creds.Verify(user, pass)
			if !matched {
				cred, matched = m.deps.Creds.LookupByPassword(pass)
			}
		} else {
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
			m.deps.Creds.Redeem(cred, "redis", sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	sess.username = user
	sess.authType = authType
	sess.authed = true

	telemetry.IncAuthAttempt("redis", userClass, "accepted")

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
			Protocol:      "redis",
			Module:        "redis",
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) handleScan(args []string, w *respWriter) core.TokenCounts {
	if len(args) < 1 {
		w.writeError("ERR wrong number of arguments for 'scan' command")
		return core.TokenCounts{}
	}
	cursor, err := strconv.Atoi(args[0])
	if err != nil || cursor < 0 {
		w.writeError("ERR invalid cursor")
		return core.TokenCounts{}
	}

	matchPat := "*"
	count := 10
	typeFilter := ""
	for i := 1; i < len(args); i++ {
		opt := strings.ToUpper(args[i])
		switch opt {
		case "MATCH":
			if i+1 >= len(args) {
				w.writeError("ERR syntax error")
				return core.TokenCounts{}
			}
			matchPat = args[i+1]
			i++
		case "COUNT":
			if i+1 >= len(args) {
				w.writeError("ERR syntax error")
				return core.TokenCounts{}
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 1 {
				w.writeError("ERR value is not an integer or out of range")
				return core.TokenCounts{}
			}
			if n > 1000 {
				n = 1000
			}
			count = n
			i++
		case "TYPE":
			if i+1 >= len(args) {
				w.writeError("ERR syntax error")
				return core.TokenCounts{}
			}
			typeFilter = strings.ToLower(args[i+1])
			i++
		default:
			w.writeError("ERR syntax error")
			return core.TokenCounts{}
		}
	}

	var batch []string
	idx := cursor
	scanned := 0
	for idx < len(m.keys) && scanned < count {
		k := m.keys[idx]
		idx++
		scanned++
		if !matchGlob(matchPat, k) {
			continue
		}
		if typeFilter != "" && resolveKeyType(k, m.keyTypes) != typeFilter {
			continue
		}
		batch = append(batch, k)
	}
	nextCursor := 0
	if idx < len(m.keys) {
		nextCursor = idx
	}

	w.writeArrayHeader(2)
	w.writeBulk(strconv.Itoa(nextCursor))
	w.writeStringArray(batch)
	return estimateSliceTokens(batch)
}

func (m *Module) handleConfig(sess *session, args []string, w *respWriter) {
	if len(args) == 0 {
		w.writeError("ERR wrong number of arguments for 'config' command")
		return
	}
	sub := strings.ToUpper(args[0])
	switch sub {
	case "GET":
		if len(args) < 2 {
			w.writeError("ERR wrong number of arguments for 'config|get' command")
			return
		}
		pairs := make([]string, 0, 16)
		seen := make(map[string]struct{})
		for _, pat := range args[1:] {
			for k, v := range sess.cfg {
				if _, ok := seen[k]; ok {
					continue
				}
				if matchGlob(strings.ToLower(pat), k) {
					seen[k] = struct{}{}
					pairs = append(pairs, k, v)
				}
			}
		}
		if sess.proto >= 3 {
			w.writeMapHeader(len(pairs)/2, sess.proto)
			for _, p := range pairs {
				w.writeBulk(p)
			}
		} else {
			w.writeStringArray(pairs)
		}

	case "SET":
		if len(args) < 3 || (len(args)-1)%2 != 0 {
			w.writeError("ERR wrong number of arguments for 'config|set' command")
			return
		}
		for i := 1; i+1 < len(args); i += 2 {
			sess.cfg[strings.ToLower(args[i])] = args[i+1]
		}
		w.writeSimple("OK")

	case "RESETSTAT", "REWRITE":
		w.writeSimple("OK")

	default:
		w.writeError(fmt.Sprintf("ERR Unknown subcommand or wrong number of arguments for 'config|%s'.", strings.ToLower(sub)))
	}
}

func (m *Module) handleClient(sess *session, args []string, w *respWriter) {
	if len(args) == 0 {
		w.writeError("ERR wrong number of arguments for 'client' command")
		return
	}
	sub := strings.ToUpper(args[0])
	switch sub {
	case "SETNAME":
		if len(args) != 2 {
			w.writeError("ERR wrong number of arguments for 'client|setname' command")
			return
		}
		sess.clientName = args[1]
		w.writeSimple("OK")
	case "GETNAME":
		if sess.clientName == "" {
			w.writeNull(sess.proto)
		} else {
			w.writeBulk(sess.clientName)
		}
	case "ID":
		w.writeInt(sess.clientID)
	case "SETINFO":
		w.writeSimple("OK")
	case "INFO":
		w.writeBulk(fmt.Sprintf(
			"id=%d addr=%s:51234 laddr=127.0.0.1:%d fd=8 name=%s age=%d idle=0 flags=N db=%d sub=0 psub=0 ssub=0 multi=-1 qbuf=26 qbuf-free=20448 argv-mem=10 obl=0 oll=0 omem=0 tot-mem=20520 events=r cmd=client|info user=%s redir=-1 resp=%d\n",
			sess.clientID, sess.rawIP, m.port, sess.clientName, int64(time.Since(sess.startedAt).Seconds()), sess.db, sess.username, sess.proto,
		))
	case "LIST":
		w.writeBulk(fmt.Sprintf(
			"id=%d addr=%s:51234 laddr=127.0.0.1:%d fd=8 name=%s age=%d idle=0 flags=N db=%d sub=0 psub=0 ssub=0 multi=-1 cmd=client|list user=%s resp=%d\n",
			sess.clientID, sess.rawIP, m.port, sess.clientName, int64(time.Since(sess.startedAt).Seconds()), sess.db, sess.username, sess.proto,
		))
	default:
		w.writeSimple("OK")
	}
}

func (m *Module) handleCommandMeta(args []string, w *respWriter) {
	supported := []string{
		"ping", "echo", "hello", "auth", "info", "dbsize", "keys", "scan",
		"get", "mget", "hgetall", "type", "config", "save", "bgsave",
		"slaveof", "replicaof", "module", "flushall", "flushdb", "set",
		"select", "client", "command", "role", "time", "quit",
	}
	if len(args) == 0 {
		w.writeArrayHeader(len(supported))
		for _, name := range supported {
			w.writeArrayHeader(6)
			w.writeBulk(name)
			w.writeInt(-1)
			w.writeArrayHeader(0)
			w.writeInt(0)
			w.writeInt(0)
			w.writeInt(0)
		}
		return
	}
	sub := strings.ToUpper(args[0])
	switch sub {
	case "COUNT":
		w.writeInt(int64(len(supported)))
	case "LIST":
		w.writeStringArray(supported)
	case "DOCS":
		w.writeArrayHeader(0)
	default:
		w.writeArrayHeader(0)
	}
}

func (m *Module) generateKeyJSON(sess *session, key string) core.Doc {
	rng := seededRand(m.seeder(), "redis-size", key)
	targetBytes := 2048 + rng.IntN(6145) // 2 KB .. 8 KB

	var (
		vars     map[string]string
		credUser string
		credPass string
	)
	if isSensitiveKey(key) && m.deps != nil && m.deps.Creds != nil {
		cred := m.deps.Creds.Issue(sess.campSeed, sess.ipHash, "redis")
		credUser = cred.Username
		credPass = cred.Password
		vars = map[string]string{
			"user":     credUser,
			"password": credPass,
		}
	}

	if m.deps != nil && m.deps.Gen != nil {
		return m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindJSON,
			Protocol:    "redis",
			Resource:    key,
			TargetBytes: targetBytes,
			Vars:        vars,
		})
	}
	return fallbackJSON(key, credUser, credPass, targetBytes)
}

func (m *Module) recordCommand(sess *session, args []string, think time.Duration, bytesSent int64, tokens core.TokenCounts, now time.Time) {
	cmd := strings.ToUpper(args[0])
	fullCmd := strings.Join(args, " ")
	cls, intents := forensics.ClassifyQuery("redis", fullCmd)
	telemetry.IncDBQuery("redis", cls)

	intentNames := make([]string, 0, len(intents))
	for _, it := range intents {
		telemetry.IncIntent(it.Name, it.MITRE)
		intentNames = append(intentNames, it.Name)
	}

	if tokens.O200k > 0 {
		telemetry.IncTokensBurned("redis", "o200k", sess.actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tokens.O200k)*usdPerO200kToken)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned("redis", "claude", sess.actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned("redis", "sp", sess.actorClass, tokens.SP)
	}

	if m.deps == nil || m.deps.Sink == nil {
		return
	}
	loggedCmd := fullCmd
	if m.maskPasswords() && (cmd == "AUTH" || cmd == "HELLO") {
		loggedCmd = maskAuthInCmd(args)
	}
	if len(loggedCmd) > maxLoggedCmdBytes {
		loggedCmd = loggedCmd[:maxLoggedCmdBytes] + "..."
	}

	fields := map[string]any{
		"cmd":          cmd,
		"query_class":  cls,
		"query":        loggedCmd,
		"query_chars":  len(fullCmd),
		"query_sha256": telemetry.ShortSHA256(loggedCmd),
		"proto":        sess.proto,
		"args_count":   len(args),
	}
	if sess.username != "" {
		fields["username"] = sess.username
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
		Protocol:      "redis",
		Module:        "redis",
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
		BytesSent:     bytesSent,
		Tokens:        tokens,
		Estimated:     true,
		ActorClass:    sess.actorClass,
		Fields:        fields,
	})
}

func (m *Module) seeder() *core.Seeder {
	if m.deps != nil {
		return m.deps.Seeder
	}
	return nil
}

func (m *Module) identity() *identity.Identity {
	if m.deps != nil {
		return m.deps.Identity
	}
	return nil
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

func maskAuthInCmd(args []string) string {
	if len(args) == 0 {
		return ""
	}
	cmd := strings.ToUpper(args[0])
	cp := make([]string, len(args))
	copy(cp, args)
	if cmd == "AUTH" {
		if len(cp) == 2 {
			cp[1] = "***"
		} else if len(cp) >= 3 {
			cp[2] = "***"
		}
	} else if cmd == "HELLO" {
		for i := 1; i+2 < len(cp); i++ {
			if strings.EqualFold(cp[i], "AUTH") {
				cp[i+2] = "***"
				i += 2
			}
		}
	}
	return strings.Join(cp, " ")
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

func estimateSliceTokens(items []string) core.TokenCounts {
	total := 0
	for _, s := range items {
		total += len(s) + 1
	}
	return estimateTextTokens(total)
}
