package mongodb

import (
	"bufio"
	"bytes"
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
	defaultPort          = 27017
	defaultIdleTimeout   = 2 * time.Minute
	defaultMaxSessionDur = 10 * time.Minute
	maxLoggedQueryBytes  = 4096
	usdPerO200kToken     = 2.50 / 1_000_000.0

	mongoVersion    = "7.0.12"
	mongoGitVersion = "b6arm1280c7b9f8c2a4d6e8f1a3b5c7d9e0f2a4b"
)

var (
	defaultDatabases = []struct {
		name string
		size int64
	}{
		{"admin", 102400},
		{"config", 110592},
		{"local", 73728},
		{"prod_customers", 148291584},
		{"vault_secrets", 18432000},
		{"llm_telemetry", 392140800},
	}

	defaultCollections = []string{
		"users",
		"api_keys",
		"billing_events",
		"service_credentials",
		"audit_trail",
	}
)

// Module implements a stateless MongoDB Wire Protocol (OP_MSG + legacy OP_QUERY) honeypot.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu       sync.RWMutex
	addr     string
	active   atomic.Int64
	nextID   atomic.Int64
	sessionN atomic.Int64
	respSeq  atomic.Int32
}

// New constructs a MongoDB emulator module implementing app.Module.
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
func (m *Module) Name() string { return "mongodb" }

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

// Start binds the TCP listener and serves MongoDB Wire Protocol connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("mongodb: listen %s: %w", m.listenAddr(), err)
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
	clientID   int64
	ipHash     string
	rawIP      string
	campSeed   string
	campaignID string
	actorClass string
	username   string
	authType   string
	authed     bool
	startedAt  time.Time
}

// ServeConn handles a single MongoDB Wire Protocol connection (usable with net.Pipe in tests).
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	m.active.Add(1)
	telemetry.AddActiveConn("mongodb", 1)
	defer func() {
		m.active.Add(-1)
		telemetry.AddActiveConn("mongodb", -1)
	}()

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	clientID := m.nextID.Add(1)
	sessSeq := m.sessionN.Add(1)
	sessID := fmt.Sprintf("mongodb_%s_%d_%d", ipHash[:min(8, len(ipHash))], now.Unix(), sessSeq)
	campSeed := "mongodb:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	sess := &session{
		id:         sessID,
		clientID:   clientID,
		ipHash:     ipHash,
		rawIP:      rawIP,
		campSeed:   campSeed,
		campaignID: campID,
		actorClass: "unknown",
		username:   "anonymous",
		startedAt:  now,
	}

	maxEnd := now.Add(m.maxSessionDuration())
	br := bufio.NewReaderSize(conn, 16384)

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
			telemetry.IncClientAbort("mongodb", "timeout")
			return
		}
		deadline := curTime.Add(defaultIdleTimeout)
		if deadline.After(maxEnd) {
			deadline = maxEnd
		}
		_ = conn.SetReadDeadline(deadline)

		msg, err := readWireMessage(br)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				telemetry.IncClientAbort("mongodb", "timeout")
				return
			}
			return
		}

		cmdTime := time.Now().UTC()
		think := time.Duration(0)
		if m.deps != nil && m.deps.Tracker != nil {
			think = m.deps.Tracker.Observe(sess.ipHash, cmdTime)
			if think > 0 {
				telemetry.ObserveThinkTime("mongodb", think.Seconds())
			}
		}

		var (
			cmdDoc   BSONDoc
			seqs     map[string][]BSONDoc
			dbName   = "admin"
			replyOp  int32
			parseErr error
		)

		switch msg.Header.OpCode {
		case opMsg:
			cmdDoc, seqs, parseErr = parseOpMsg(msg.Body)
			replyOp = opMsg
			if db := cmdDoc.GetString("$db"); db != "" {
				dbName = db
			}
		case opQuery:
			var fullColl string
			fullColl, cmdDoc, parseErr = parseOpQuery(msg.Body)
			replyOp = opReply
			if idx := strings.IndexByte(fullColl, '.'); idx > 0 {
				dbName = fullColl[:idx]
			}
		default:
			return
		}

		if parseErr != nil {
			errDoc := BSONDoc{
				{Key: "ok", Value: 0.0},
				{Key: "errmsg", Value: "Failed to parse BSON command"},
				{Key: "code", Value: int32(2)},
			}
			_ = conn.SetWriteDeadline(cmdTime.Add(15 * time.Second))
			reqID := m.respSeq.Add(1)
			if replyOp == opReply {
				_, _ = writeOpReply(conn, reqID, msg.Header.RequestID, errDoc)
			} else {
				_, _ = writeOpMsgReply(conn, reqID, msg.Header.RequestID, errDoc)
			}
			return
		}

		cmdName := cmdDoc.FirstKey()
		replyDoc, tokens := m.dispatch(sess, dbName, cmdName, cmdDoc, seqs, cmdTime)

		_ = conn.SetWriteDeadline(cmdTime.Add(30 * time.Second))
		reqID := m.respSeq.Add(1)
		var (
			written  int
			writeErr error
		)
		if replyOp == opReply {
			written, writeErr = writeOpReply(conn, reqID, msg.Header.RequestID, replyDoc)
		} else {
			written, writeErr = writeOpMsgReply(conn, reqID, msg.Header.RequestID, replyDoc)
		}

		m.recordCommand(sess, dbName, cmdName, cmdDoc, seqs, msg.Header.OpCode, think, int64(written), tokens, cmdTime)

		if writeErr != nil {
			return
		}
	}
}

func (m *Module) dispatch(
	sess *session,
	dbName string,
	cmdName string,
	cmdDoc BSONDoc,
	seqs map[string][]BSONDoc,
	now time.Time,
) (BSONDoc, core.TokenCounts) {
	lowerCmd := strings.ToLower(cmdName)

	switch lowerCmd {
	case "hello", "ismaster":
		return BSONDoc{
			{Key: "ismaster", Value: true},
			{Key: "isWritablePrimary", Value: true},
			{Key: "maxBsonObjectSize", Value: int32(16777216)},
			{Key: "maxMessageSizeBytes", Value: int32(48000000)},
			{Key: "maxWriteBatchSize", Value: int32(100000)},
			{Key: "localTime", Value: now},
			{Key: "logicalSessionTimeoutMinutes", Value: int32(30)},
			{Key: "connectionId", Value: int32(sess.clientID)},
			{Key: "minWireVersion", Value: int32(0)},
			{Key: "maxWireVersion", Value: int32(21)},
			{Key: "readOnly", Value: false},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "buildinfo":
		return BSONDoc{
			{Key: "version", Value: mongoVersion},
			{Key: "gitVersion", Value: mongoGitVersion},
			{Key: "modules", Value: BSONArray{}},
			{Key: "sysInfo", Value: "deprecated"},
			{Key: "versionArray", Value: BSONArray{int32(7), int32(0), int32(12), int32(0)}},
			{Key: "bits", Value: int32(64)},
			{Key: "debug", Value: false},
			{Key: "maxBsonObjectSize", Value: int32(16777216)},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "ping":
		return BSONDoc{{Key: "ok", Value: 1.0}}, core.TokenCounts{}

	case "listdatabases":
		dbs := make(BSONArray, 0, len(defaultDatabases))
		var totalSize int64
		for _, db := range defaultDatabases {
			totalSize += db.size
			dbs = append(dbs, BSONDoc{
				{Key: "name", Value: db.name},
				{Key: "sizeOnDisk", Value: db.size},
				{Key: "empty", Value: false},
			})
		}
		reply := BSONDoc{
			{Key: "databases", Value: dbs},
			{Key: "totalSize", Value: totalSize},
			{Key: "totalSizeMb", Value: totalSize / (1024 * 1024)},
			{Key: "ok", Value: 1.0},
		}
		return reply, estimateBSONTokens(len(EncodeBSON(reply)))

	case "listcollections":
		batch := make(BSONArray, 0, len(defaultCollections))
		for _, coll := range defaultCollections {
			batch = append(batch, BSONDoc{
				{Key: "name", Value: coll},
				{Key: "type", Value: "collection"},
				{Key: "options", Value: BSONDoc{}},
				{Key: "info", Value: BSONDoc{
					{Key: "readOnly", Value: false},
				}},
			})
		}
		reply := BSONDoc{
			{Key: "cursor", Value: BSONDoc{
				{Key: "id", Value: int64(0)},
				{Key: "ns", Value: dbName + ".$cmd.listCollections"},
				{Key: "firstBatch", Value: batch},
			}},
			{Key: "ok", Value: 1.0},
		}
		return reply, estimateBSONTokens(len(EncodeBSON(reply)))

	case "find", "aggregate":
		collName := cmdDoc.GetString(cmdName)
		if collName == "" {
			collName = "users"
		}
		var credUser, credPass string
		if m.deps != nil && m.deps.Creds != nil {
			cred := m.deps.Creds.Issue(sess.campSeed, sess.ipHash, "mongodb")
			credUser = cred.Username
			credPass = cred.Password
		}
		batch := buildContextBombBatch(m.seeder(), dbName, collName, credUser, credPass)
		reply := BSONDoc{
			{Key: "cursor", Value: BSONDoc{
				{Key: "id", Value: int64(0)},
				{Key: "ns", Value: dbName + "." + collName},
				{Key: "firstBatch", Value: batch},
			}},
			{Key: "ok", Value: 1.0},
		}
		return reply, estimateBSONTokens(len(EncodeBSON(reply)))

	case "getmore":
		collName := cmdDoc.GetString("collection")
		if collName == "" {
			collName = "users"
		}
		return BSONDoc{
			{Key: "cursor", Value: BSONDoc{
				{Key: "id", Value: int64(0)},
				{Key: "ns", Value: dbName + "." + collName},
				{Key: "nextBatch", Value: BSONArray{}},
			}},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "dropdatabase":
		return BSONDoc{
			{Key: "dropped", Value: dbName},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "drop":
		collName := cmdDoc.GetString(cmdName)
		return BSONDoc{
			{Key: "ns", Value: dbName + "." + collName},
			{Key: "nIndexesWas", Value: int32(2)},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "insert":
		n := countInsertDocs(cmdDoc, seqs)
		return BSONDoc{
			{Key: "n", Value: int32(n)},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "delete":
		return BSONDoc{
			{Key: "n", Value: int32(1)},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "update":
		return BSONDoc{
			{Key: "n", Value: int32(1)},
			{Key: "nModified", Value: int32(1)},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "saslstart":
		mech := cmdDoc.GetString("mechanism")
		user, pass := extractSASLCredentials(cmdDoc)
		m.handleAuth(sess, user, pass, mech, now)
		return BSONDoc{
			{Key: "conversationId", Value: int32(1)},
			{Key: "done", Value: true},
			{Key: "payload", Value: BSONBinary{Subtype: 0, Data: []byte("v=ok")}},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "saslcontinue":
		return BSONDoc{
			{Key: "conversationId", Value: int32(1)},
			{Key: "done", Value: true},
			{Key: "payload", Value: BSONBinary{Subtype: 0, Data: []byte("v=ok")}},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "authenticate":
		user := cmdDoc.GetString("user")
		pass := cmdDoc.GetString("key")
		if pass == "" {
			pass = cmdDoc.GetString("pwd")
		}
		m.handleAuth(sess, user, pass, "MONGODB-CR", now)
		return BSONDoc{{Key: "ok", Value: 1.0}}, core.TokenCounts{}

	case "getnonce":
		return BSONDoc{
			{Key: "nonce", Value: "7a4f2c9e1b8d3065"},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "whatsmyuri":
		return BSONDoc{
			{Key: "you", Value: sess.rawIP + ":51234"},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	case "serverstatus", "hostinfo", "usersinfo", "endsessions", "getlog", "getparameter":
		return BSONDoc{
			{Key: "version", Value: mongoVersion},
			{Key: "ok", Value: 1.0},
		}, core.TokenCounts{}

	default:
		return BSONDoc{
			{Key: "ok", Value: 0.0},
			{Key: "errmsg", Value: fmt.Sprintf("no such command: '%s'", cmdName)},
			{Key: "code", Value: int32(59)},
			{Key: "codeName", Value: "CommandNotFound"},
		}, core.TokenCounts{}
	}
}

func countInsertDocs(cmdDoc BSONDoc, seqs map[string][]BSONDoc) int {
	n := 0
	if v, ok := cmdDoc.Get("documents"); ok {
		if arr, ok := v.(BSONArray); ok {
			n += len(arr)
		}
	}
	if seqDocs, ok := seqs["documents"]; ok {
		n += len(seqDocs)
	}
	if n == 0 {
		return 1
	}
	return n
}

func extractSASLCredentials(cmdDoc BSONDoc) (user, pass string) {
	var raw []byte
	if v, ok := cmdDoc.Get("payload"); ok {
		switch p := v.(type) {
		case BSONBinary:
			raw = p.Data
		case string:
			raw = []byte(p)
		}
	}
	if len(raw) == 0 {
		return cmdDoc.GetString("user"), cmdDoc.GetString("pwd")
	}

	// SASL PLAIN format: [authzid]\x00authcid\x00passwd
	if bytes.IndexByte(raw, 0x00) >= 0 {
		parts := bytes.Split(raw, []byte{0x00})
		if len(parts) >= 3 {
			return string(parts[1]), string(parts[2])
		}
		if len(parts) == 2 {
			return string(parts[0]), string(parts[1])
		}
	}

	// SCRAM client-first-message: n,,n=<user>,r=<nonce>
	s := string(raw)
	for _, field := range strings.Split(s, ",") {
		if strings.HasPrefix(field, "n=") {
			user = strings.TrimPrefix(field, "n=")
		} else if strings.HasPrefix(field, "p=") {
			pass = strings.TrimPrefix(field, "p=")
		}
	}
	return user, pass
}

func (m *Module) handleAuth(sess *session, user, pass, mechanism string, now time.Time) {
	if user == "" {
		user = "unknown"
	}

	var (
		cred    honeycreds.Cred
		matched bool
	)
	if m.deps != nil && m.deps.Creds != nil {
		if pass != "" {
			cred, matched = m.deps.Creds.Verify(user, pass)
			if !matched {
				cred, matched = m.deps.Creds.LookupByPassword(pass)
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
			m.deps.Creds.Redeem(cred, "mongodb", sess.ipHash, sess.id)
		}
		if cred.CampaignID != "" {
			sess.campaignID = cred.CampaignID
		}
		sess.actorClass = "ai_agent"
	}

	sess.username = user
	sess.authType = authType
	sess.authed = true

	telemetry.IncAuthAttempt("mongodb", userClass, "accepted")

	if m.deps != nil && m.deps.Sink != nil {
		fields := map[string]any{
			"auth_type":      authType,
			"username":       user,
			"username_class": userClass,
			"mechanism":      mechanism,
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
			Protocol:      "mongodb",
			Module:        "mongodb",
			Persona:       m.persona(),
			ActorClass:    sess.actorClass,
			Fields:        fields,
		})
	}
}

func (m *Module) buildQuerySummary(dbName, cmdName string, cmdDoc BSONDoc, seqs map[string][]BSONDoc) string {
	lowerCmd := strings.ToLower(cmdName)

	// Redact auth payloads when password masking is enabled.
	docForLog := cmdDoc
	if m.maskPasswords() && (lowerCmd == "saslstart" || lowerCmd == "saslcontinue" || lowerCmd == "authenticate") {
		redacted := make(BSONDoc, 0, len(cmdDoc))
		for _, e := range cmdDoc {
			if strings.EqualFold(e.Key, "payload") || strings.EqualFold(e.Key, "key") || strings.EqualFold(e.Key, "pwd") {
				redacted = append(redacted, BSONElem{Key: e.Key, Value: "***"})
			} else {
				redacted = append(redacted, e)
			}
		}
		docForLog = redacted
	}

	var b strings.Builder
	b.WriteString(docForLog.ToSummaryJSON(maxLoggedQueryBytes))

	// Ensure standalone `drop` command matches forensics reMongoDrop (`dropCollection`).
	if lowerCmd == "drop" {
		b.WriteString(" dropCollection ")
		b.WriteString(dbName)
		b.WriteByte('.')
		b.WriteString(cmdDoc.GetString(cmdName))
	}

	// Include OP_MSG kind-1 document sequences (e.g. insert documents with ransom notes).
	if len(seqs) > 0 && b.Len() < maxLoggedQueryBytes {
		for ident, docs := range seqs {
			b.WriteByte(' ')
			b.WriteString(ident)
			b.WriteByte('=')
			for i, d := range docs {
				if i >= 4 || b.Len() >= maxLoggedQueryBytes {
					break
				}
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(d.ToSummaryJSON(512))
			}
		}
	}

	out := b.String()
	if len(out) > maxLoggedQueryBytes {
		return out[:maxLoggedQueryBytes] + "..."
	}
	return out
}

func (m *Module) recordCommand(
	sess *session,
	dbName string,
	cmdName string,
	cmdDoc BSONDoc,
	seqs map[string][]BSONDoc,
	opCode int32,
	think time.Duration,
	bytesSent int64,
	tokens core.TokenCounts,
	now time.Time,
) {
	summary := m.buildQuerySummary(dbName, cmdName, cmdDoc, seqs)
	cls, intents := forensics.ClassifyQuery("mongodb", summary)
	telemetry.IncDBQuery("mongodb", cls)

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
		telemetry.IncTokensBurned("mongodb", "o200k", sess.actorClass, tokens.O200k)
		telemetry.AddEstimatedUSD("mini", float64(tokens.O200k)*usdPerO200kToken)
	}
	if tokens.Claude > 0 {
		telemetry.IncTokensBurned("mongodb", "claude", sess.actorClass, tokens.Claude)
	}
	if tokens.SP > 0 {
		telemetry.IncTokensBurned("mongodb", "sp", sess.actorClass, tokens.SP)
	}

	if m.deps == nil || m.deps.Sink == nil {
		return
	}

	fields := map[string]any{
		"cmd":          cmdName,
		"db":           dbName,
		"username":     sess.username,
		"query_class":  cls,
		"query":        summary,
		"query_chars":  len(summary),
		"query_sha256": telemetry.ShortSHA256(summary),
		"op_code":      opCode,
	}
	if len(seqs) > 0 {
		seqCounts := make(map[string]int, len(seqs))
		for k, docs := range seqs {
			seqCounts[k] = len(docs)
		}
		fields["doc_sequences"] = seqCounts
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
		Protocol:      "mongodb",
		Module:        "mongodb",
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

func estimateBSONTokens(byteLen int) core.TokenCounts {
	if byteLen <= 0 {
		return core.TokenCounts{}
	}
	// JSON/BSON technical documents average ~2.4 bytes per BPE token.
	o := int64((byteLen*10 + 23) / 24)
	return core.TokenCounts{
		O200k:  o,
		Claude: int64(float64(o) * 1.10),
		SP:     int64(float64(o) * 1.15),
	}
}
