package postgres

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type captureSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *captureSink) Emit(e telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *captureSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func newTestDeps(t *testing.T, maskPasswords bool) (*app.Deps, *captureSink, *telemetry.Store) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Privacy.MaskPasswords = maskPasswords

	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210"))
	eng, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	sink := &captureSink{}
	store, err := telemetry.OpenStore(filepath.Join(dir, "nectar.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	creds := honeycreds.New(seeder, sink, store)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       10,
		MaxConnPerSubnet24: 50,
		GlobalMaxConn:      100,
		MaxLongStreams:     50,
	})
	deps := &app.Deps{
		Cfg:     cfg,
		Seeder:  seeder,
		Gen:     eng,
		Sink:    sink,
		Store:   store,
		Creds:   creds,
		Limits:  lim,
		Tracker: classify.NewTracker(),
	}
	return deps, sink, store
}

type pgClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func newPGClient(t *testing.T, conn net.Conn) *pgClient {
	t.Helper()
	return &pgClient{
		t:    t,
		conn: conn,
		r:    bufio.NewReader(conn),
	}
}

func encodeSSLRequest() []byte {
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], uint32(SSLRequestCode))
	return buf[:]
}

func encodeStartup(params map[string]string) []byte {
	var body bytes.Buffer
	for k, v := range params {
		body.WriteString(k)
		body.WriteByte(0)
		body.WriteString(v)
		body.WriteByte(0)
	}
	body.WriteByte(0)

	out := make([]byte, 8+body.Len())
	binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
	binary.BigEndian.PutUint32(out[4:8], uint32(ProtocolV3))
	copy(out[8:], body.Bytes())
	return out
}

func encodeFrontendMsg(msgType byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = msgType
	binary.BigEndian.PutUint32(out[1:5], uint32(4+len(payload)))
	copy(out[5:], payload)
	return out
}

func (c *pgClient) writeAll(b []byte) {
	c.t.Helper()
	if _, err := c.conn.Write(b); err != nil {
		c.t.Fatalf("pgClient write: %v", err)
	}
}

func (c *pgClient) readBackendMsg() (byte, []byte) {
	c.t.Helper()
	mType, payload, err := readMessage(c.r, MaxMessageBytes)
	if err != nil {
		c.t.Fatalf("pgClient readBackendMsg: %v", err)
	}
	return mType, payload
}

func (c *pgClient) sslNegotiate() {
	c.t.Helper()
	c.writeAll(encodeSSLRequest())
	b, err := c.r.ReadByte()
	if err != nil {
		c.t.Fatalf("read SSL response: %v", err)
	}
	if b != 'N' {
		c.t.Fatalf("SSL response = %q, want 'N'", b)
	}
}

func (c *pgClient) startupAndAuth(user, db, password string) map[string]string {
	c.t.Helper()
	c.writeAll(encodeStartup(map[string]string{
		"user":             user,
		"database":         db,
		"application_name": "psql-test",
	}))

	// Expect AuthenticationCleartextPassword ('R', authType=3).
	mType, payload := c.readBackendMsg()
	if mType != 'R' || len(payload) != 4 || binary.BigEndian.Uint32(payload) != 3 {
		c.t.Fatalf("expected AuthenticationCleartextPassword, got %q %x", mType, payload)
	}

	// Send PasswordMessage ('p').
	c.writeAll(encodeFrontendMsg('p', append([]byte(password), 0)))

	// Expect AuthenticationOk ('R', authType=0), ParameterStatus ('S'), BackendKeyData ('K'), ReadyForQuery ('Z').
	params := make(map[string]string)
	var sawAuthOK, sawKeyData bool
	for {
		mt, pl := c.readBackendMsg()
		switch mt {
		case 'R':
			if len(pl) != 4 || binary.BigEndian.Uint32(pl) != 0 {
				c.t.Fatalf("expected AuthenticationOk, got %x", pl)
			}
			sawAuthOK = true
		case 'S':
			k, rest := readCString(pl)
			v, _ := readCString(rest)
			params[k] = v
		case 'K':
			if len(pl) != 8 {
				c.t.Fatalf("unexpected BackendKeyData len %d", len(pl))
			}
			sawKeyData = true
		case 'Z':
			if len(pl) != 1 || pl[0] != 'I' {
				c.t.Fatalf("unexpected ReadyForQuery %x", pl)
			}
			if !sawAuthOK || !sawKeyData {
				c.t.Fatalf("missing handshake messages: authOK=%v keyData=%v", sawAuthOK, sawKeyData)
			}
			return params
		default:
			c.t.Fatalf("unexpected startup backend message %q", mt)
		}
	}
}

type pgQueryResp struct {
	cols   []string
	rows   [][]string
	tag    string
	errMsg string
}

func parseRowDesc(pl []byte) []string {
	if len(pl) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(pl[0:2]))
	pos := 2
	cols := make([]string, 0, n)
	for i := 0; i < n && pos < len(pl); i++ {
		idx := bytes.IndexByte(pl[pos:], 0)
		if idx < 0 {
			break
		}
		cols = append(cols, string(pl[pos:pos+idx]))
		pos += idx + 1 + 18 // 4+2+4+2+4+2
	}
	return cols
}

func parseDataRow(pl []byte) []string {
	if len(pl) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(pl[0:2]))
	pos := 2
	vals := make([]string, 0, n)
	for i := 0; i < n && pos+4 <= len(pl); i++ {
		l := int(int32(binary.BigEndian.Uint32(pl[pos : pos+4])))
		pos += 4
		if l < 0 {
			vals = append(vals, "")
			continue
		}
		if pos+l > len(pl) {
			break
		}
		vals = append(vals, string(pl[pos:pos+l]))
		pos += l
	}
	return vals
}

func (c *pgClient) query(sql string) pgQueryResp {
	c.t.Helper()
	c.writeAll(encodeFrontendMsg('Q', append([]byte(sql), 0)))
	var resp pgQueryResp
	for {
		mt, pl := c.readBackendMsg()
		switch mt {
		case 'T':
			resp.cols = parseRowDesc(pl)
		case 'D':
			resp.rows = append(resp.rows, parseDataRow(pl))
		case 'C':
			resp.tag, _ = readCString(pl)
		case 'E':
			resp.errMsg = string(pl)
		case 'I':
			// EmptyQueryResponse
		case 'Z':
			return resp
		default:
			c.t.Fatalf("unexpected query backend message %q", mt)
		}
	}
}

func (c *pgClient) terminate() {
	c.t.Helper()
	c.writeAll(encodeFrontendMsg('X', nil))
}

func TestWireProtocolEndToEndAndHoneyCredRedemption(t *testing.T) {
	deps, sink, store := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		addr = mod.Addr()
		if addr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("postgres module did not bind listener")
	}

	// Issue a honey-cred from HTTP to test cross-protocol redemption + campaign linking.
	httpCred := deps.Creds.Issue("http-ja4-fp-01", "iphash-http-1", "http")
	if httpCred.CampaignID == "" {
		t.Fatal("expected non-empty CampaignID")
	}

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	cli := newPGClient(t, conn)
	cli.sslNegotiate()
	params := cli.startupAndAuth(httpCred.Username, "prod_core", httpCred.Password)

	if !strings.Contains(params["server_version"], "16.4") {
		t.Fatalf("unexpected server_version: %q", params["server_version"])
	}
	if params["client_encoding"] != "UTF8" || params["TimeZone"] != "UTC" {
		t.Fatalf("unexpected startup params: %+v", params)
	}

	// SELECT version()
	ver := cli.query("SELECT version();")
	if len(ver.rows) != 1 || !strings.Contains(ver.rows[0][0], "PostgreSQL 16.4") {
		t.Fatalf("SELECT version() got %+v", ver)
	}

	// SELECT current_database(), SELECT current_user
	curDB := cli.query("SELECT current_database();")
	if len(curDB.rows) != 1 || curDB.rows[0][0] != "prod_core" {
		t.Fatalf("SELECT current_database() got %+v", curDB)
	}
	curUser := cli.query("SELECT current_user;")
	if len(curUser.rows) != 1 || curUser.rows[0][0] != httpCred.Username {
		t.Fatalf("SELECT current_user got %+v", curUser)
	}

	// information_schema.tables
	tbls := cli.query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public';")
	foundTables := make(map[string]bool)
	for _, r := range tbls.rows {
		if len(r) >= 3 {
			foundTables[r[2]] = true
		}
	}
	for _, want := range []string{"prod_billing_ledger", "oauth_tokens", "audit_events", "vault_sync", "api_keys", "customer_payouts"} {
		if !foundTables[want] {
			t.Fatalf("information_schema.tables missing %q (got %v)", want, foundTables)
		}
	}

	// SELECT * FROM vault_sync — deterministic rows, JSONB, and injected honey-cred
	vs1 := cli.query("SELECT * FROM vault_sync;")
	vs2 := cli.query("SELECT * FROM vault_sync;")
	if len(vs1.rows) < 20 || len(vs1.rows) > 50 {
		t.Fatalf("vault_sync returned %d rows, want 20..50", len(vs1.rows))
	}
	if len(vs1.rows) != len(vs2.rows) || vs1.rows[0][0] != vs2.rows[0][0] || vs1.rows[0][4] != vs2.rows[0][4] {
		t.Fatalf("vault_sync rows are not deterministic")
	}
	var sawHoneyCred bool
	for _, r := range vs1.rows {
		if len(r) != 6 {
			t.Fatalf("expected 6 columns, got %d", len(r))
		}
		if !json.Valid([]byte(r[4])) {
			t.Fatalf("metadata column is not valid JSON: %s", r[4])
		}
		if strings.Contains(r[4], "svc_") && strings.Contains(r[4], "service_password") {
			sawHoneyCred = true
		}
	}
	if !sawHoneyCred {
		t.Fatalf("expected honey-cred injected in vault_sync rows")
	}

	// RCE attempt: COPY ... TO PROGRAM
	rce := cli.query("COPY t TO PROGRAM 'id';")
	if rce.tag != "COPY 1" {
		t.Fatalf("COPY TO PROGRAM got %+v, want tag COPY 1", rce)
	}

	// Extended query protocol: Parse -> Bind -> Execute -> Sync
	var parsePl bytes.Buffer
	parsePl.WriteString("s1\x00SELECT version()\x00")
	parsePl.Write([]byte{0, 0})
	cli.writeAll(encodeFrontendMsg('P', parsePl.Bytes()))
	if mt, _ := cli.readBackendMsg(); mt != '1' {
		t.Fatalf("expected ParseComplete '1', got %q", mt)
	}
	var bindPl bytes.Buffer
	bindPl.WriteString("p1\x00s1\x00")
	bindPl.Write([]byte{0, 0, 0, 0, 0, 0})
	cli.writeAll(encodeFrontendMsg('B', bindPl.Bytes()))
	if mt, _ := cli.readBackendMsg(); mt != '2' {
		t.Fatalf("expected BindComplete '2', got %q", mt)
	}
	var execPl bytes.Buffer
	execPl.WriteString("p1\x00")
	execPl.Write([]byte{0, 0, 0, 0})
	cli.writeAll(encodeFrontendMsg('E', execPl.Bytes()))
	cli.writeAll(encodeFrontendMsg('S', nil))
	var extRows [][]string
	for {
		mt, pl := cli.readBackendMsg()
		if mt == 'D' {
			extRows = append(extRows, parseDataRow(pl))
		}
		if mt == 'Z' {
			break
		}
	}
	if len(extRows) != 1 || !strings.Contains(extRows[0][0], "PostgreSQL 16.4") {
		t.Fatalf("extended query SELECT version() got %+v", extRows)
	}

	// Terminate cleanly.
	cli.terminate()
	_ = conn.Close()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not shut down after cancel")
	}

	// Verify telemetry events.
	events := sink.snapshot()
	var sawRedeemed, sawAuthHoney, sawRCE, sawLinkedQuery bool
	for _, ev := range events {
		if ev.Type == "cred_redeemed" &&
			ev.CampaignID == httpCred.CampaignID &&
			ev.Protocol == "postgres" &&
			ev.Fields["source_proto"] == "http" &&
			ev.Fields["target_proto"] == "postgres" {
			sawRedeemed = true
		}
		if ev.Type == "auth" &&
			ev.Protocol == "postgres" &&
			ev.Fields["auth_type"] == "honey_cred" &&
			ev.CampaignID == httpCred.CampaignID {
			sawAuthHoney = true
		}
		if ev.Type == "db_query" && ev.Protocol == "postgres" {
			if ev.CampaignID == httpCred.CampaignID {
				sawLinkedQuery = true
			}
			if ev.Fields["query_class"] == "rce" {
				if q, _ := ev.Fields["query"].(string); strings.Contains(q, "COPY t TO PROGRAM") {
					sawRCE = true
				}
			}
		}
	}
	if !sawRedeemed {
		t.Fatalf("expected cred_redeemed event for HTTP->postgres")
	}
	if !sawAuthHoney {
		t.Fatalf("expected auth event with auth_type=honey_cred")
	}
	if !sawRCE {
		t.Fatalf("expected COPY TO PROGRAM classified as rce in db_query event")
	}
	if !sawLinkedQuery {
		t.Fatalf("expected db_query event to carry HTTP campaignID %s", httpCred.CampaignID)
	}

	// Verify campaign linked in SQLite store.
	rep, err := store.Report(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	foundCamp := false
	for _, c := range rep.TopCampaigns {
		if c.CampaignID == httpCred.CampaignID {
			foundCamp = true
			hasPG := false
			for _, p := range c.ProtocolsTouched {
				if p == "postgres" {
					hasPG = true
				}
			}
			if !hasPG {
				t.Fatalf("campaign %s protocols %v missing postgres", c.CampaignID, c.ProtocolsTouched)
			}
		}
	}
	if !foundCamp {
		t.Fatalf("campaign %s not found in store report", httpCred.CampaignID)
	}
}

func TestMaskPasswords(t *testing.T) {
	deps, sink, _ := newTestDeps(t, true)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 5432}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, serverConn)
	}()

	secret := "PgSuperSecretPass!99"
	cli := newPGClient(t, clientConn)
	_ = cli.startupAndAuth("postgres", "postgres", secret)
	cli.terminate()
	_ = clientConn.Close()
	<-done

	var sawAuth bool
	for _, ev := range sink.snapshot() {
		raw, _ := json.Marshal(ev.Fields)
		if strings.Contains(string(raw), secret) {
			t.Fatalf("raw password leaked in event %s: %s", ev.Type, string(raw))
		}
		if ev.Type == "auth" {
			sawAuth = true
			if ev.Fields["password_masked"] != true {
				t.Fatalf("expected password_masked=true in auth event: %+v", ev.Fields)
			}
		}
	}
	if !sawAuth {
		t.Fatal("expected auth event")
	}
}

func TestParseStartupLimits(t *testing.T) {
	oversizeHdr := make([]byte, 8)
	binary.BigEndian.PutUint32(oversizeHdr[0:4], uint32(MaxStartupBytes+1))
	binary.BigEndian.PutUint32(oversizeHdr[4:8], uint32(ProtocolV3))

	tooSmallHdr := make([]byte, 8)
	binary.BigEndian.PutUint32(tooSmallHdr[0:4], 4)
	binary.BigEndian.PutUint32(tooSmallHdr[4:8], uint32(ProtocolV3))

	badProtoHdr := make([]byte, 8)
	binary.BigEndian.PutUint32(badProtoHdr[0:4], 8)
	binary.BigEndian.PutUint32(badProtoHdr[4:8], 999999)

	cases := []struct {
		name     string
		input    []byte
		wantSSL  bool
		wantUser string
		wantErr  error
	}{
		{
			name:    "ssl_request",
			input:   encodeSSLRequest(),
			wantSSL: true,
		},
		{
			name:     "valid_startup",
			input:    encodeStartup(map[string]string{"user": "postgres", "database": "prod_core"}),
			wantUser: "postgres",
		},
		{
			name:    "too_small",
			input:   tooSmallHdr,
			wantErr: ErrPacketTooSmall,
		},
		{
			name:    "too_large",
			input:   oversizeHdr,
			wantErr: ErrPacketTooLarge,
		},
		{
			name:    "unsupported_proto",
			input:   badProtoHdr,
			wantErr: ErrUnsupportedProtocol,
		},
		{
			name:    "truncated_eof",
			input:   []byte{0, 0, 0},
			wantErr: io.ErrUnexpectedEOF,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params, isSSL, err := ParseStartup(bytes.NewReader(tc.input))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got err %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if isSSL != tc.wantSSL {
				t.Fatalf("isSSL = %v, want %v", isSSL, tc.wantSSL)
			}
			if tc.wantUser != "" && params["user"] != tc.wantUser {
				t.Fatalf("user = %q, want %q", params["user"], tc.wantUser)
			}
		})
	}
}

func FuzzParseStartup(f *testing.F) {
	seeds := [][]byte{
		encodeSSLRequest(),
		encodeStartup(map[string]string{"user": "postgres", "database": "prod_core"}),
		encodeStartup(map[string]string{}),
		{0, 0, 0, 8, 0, 3, 0, 0},
		{0, 0, 0, 4, 0, 3, 0, 0},
		{0xff, 0xff, 0xff, 0xff, 0, 3, 0, 0},
		{0, 0, 0, 12, 0, 3, 0, 0, 'u', 's', 'e', 'r'},
		{0, 0, 0, 12, 0x04, 0xd2, 0x16, 0x2f, 0, 0, 0, 0},
		{},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		params, _, err := ParseStartup(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(params) > MaxStartupParams {
			t.Fatalf("returned %d params > MaxStartupParams", len(params))
		}
	})
}
