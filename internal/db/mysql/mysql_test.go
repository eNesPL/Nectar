package mysql

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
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

	seeder := core.NewSeeder([]byte("test-secret-current-32-bytes-001"), []byte("test-secret-previous-32-bytes-00"))
	sink := &captureSink{}
	store, err := telemetry.OpenStore(filepath.Join(dir, "nectar.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	creds := honeycreds.New(seeder, sink, store)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       50,
		MaxConnPerSubnet24: 100,
		GlobalMaxConn:      500,
		MaxLongStreams:     100,
	})
	tracker := classify.NewTracker()

	deps := &app.Deps{
		Cfg:     cfg,
		Seeder:  seeder,
		Sink:    sink,
		Store:   store,
		Creds:   creds,
		Limits:  lim,
		Tracker: tracker,
	}
	return deps, sink, store
}

// testMySQLClient is a hand-written MySQL Wire Protocol v10 client for end-to-end testing.
type testMySQLClient struct {
	conn net.Conn
	r    *bufio.Reader
}

type parsedHandshake struct {
	protoVersion  byte
	serverVersion string
	connID        uint32
	scramble      []byte
	pluginName    string
}

func dialMySQL(t *testing.T, addr string) (*testMySQLClient, parsedHandshake) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	c := &testMySQLClient{conn: conn, r: bufio.NewReader(conn)}

	seq, payload, err := readPacket(c.r)
	if err != nil {
		t.Fatalf("read initial handshake: %v", err)
	}
	if seq != 0 {
		t.Fatalf("initial handshake seq=%d, want 0", seq)
	}
	hs := parseInitialHandshake(t, payload)
	return c, hs
}

func parseInitialHandshake(t *testing.T, p []byte) parsedHandshake {
	t.Helper()
	if len(p) < 40 {
		t.Fatalf("handshake too short: %d", len(p))
	}
	proto := p[0]
	nul := bytes.IndexByte(p[1:], 0x00)
	if nul < 0 {
		t.Fatal("unterminated server version")
	}
	version := string(p[1 : 1+nul])
	off := 1 + nul + 1
	connID := binary.LittleEndian.Uint32(p[off : off+4])
	off += 4
	part1 := append([]byte(nil), p[off:off+8]...)
	off += 8
	off++     // filler
	off += 2  // cap1
	off++     // charset
	off += 2  // status
	off += 2  // cap2
	off++     // auth_plugin_data_len
	off += 10 // reserved
	part2 := append([]byte(nil), p[off:off+12]...)
	off += 13 // 12 bytes + NUL
	pluginNul := bytes.IndexByte(p[off:], 0x00)
	plugin := ""
	if pluginNul >= 0 {
		plugin = string(p[off : off+pluginNul])
	}
	scramble := append(part1, part2...)
	return parsedHandshake{
		protoVersion:  proto,
		serverVersion: version,
		connID:        connID,
		scramble:      scramble,
		pluginName:    plugin,
	}
}

func buildClientHandshakeResponse(user, db string, authResp []byte, flags uint32) []byte {
	var buf bytes.Buffer
	var tmp4 [4]byte
	binary.LittleEndian.PutUint32(tmp4[:], flags)
	buf.Write(tmp4[:])
	binary.LittleEndian.PutUint32(tmp4[:], maxPacketSize)
	buf.Write(tmp4[:])
	buf.WriteByte(charsetUTF8GeneralCI)
	buf.Write(make([]byte, 23)) // reserved
	buf.WriteString(user)
	buf.WriteByte(0x00)
	if flags&clientPluginAuthLenencClientData != 0 {
		appendLenEncInt(&buf, uint64(len(authResp)))
		buf.Write(authResp)
	} else if flags&clientSecureConnection != 0 {
		buf.WriteByte(byte(len(authResp)))
		buf.Write(authResp)
	} else {
		buf.Write(authResp)
		buf.WriteByte(0x00)
	}
	if flags&clientConnectWithDB != 0 && db != "" {
		buf.WriteString(db)
		buf.WriteByte(0x00)
	}
	if flags&clientPluginAuth != 0 {
		buf.WriteString(authPluginNative)
		buf.WriteByte(0x00)
	}
	return buf.Bytes()
}

func (c *testMySQLClient) writePacket(t *testing.T, seq byte, payload []byte) {
	t.Helper()
	n := len(payload)
	hdr := [4]byte{byte(n), byte(n >> 8), byte(n >> 16), seq}
	if _, err := c.conn.Write(hdr[:]); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
	}
}

func (c *testMySQLClient) authNative(t *testing.T, hs parsedHandshake, user, pass, db string) {
	t.Helper()
	flags := clientProtocol41 | clientSecureConnection | clientPluginAuth
	if db != "" {
		flags |= clientConnectWithDB
	}
	authResp := nativePasswordResponse(hs.scramble, pass)
	c.writePacket(t, 1, buildClientHandshakeResponse(user, db, authResp, flags))
	seq, resp, err := readPacket(c.r)
	if err != nil {
		t.Fatalf("read auth response: %v", err)
	}
	if seq != 2 || len(resp) == 0 || resp[0] != 0x00 {
		t.Fatalf("expected OK_Packet (seq=2), got seq=%d payload=%x", seq, resp)
	}
}

func (c *testMySQLClient) authCleartext(t *testing.T, user, pass, db string) {
	t.Helper()
	flags := clientProtocol41 | clientPluginAuthLenencClientData
	if db != "" {
		flags |= clientConnectWithDB
	}
	c.writePacket(t, 1, buildClientHandshakeResponse(user, db, []byte(pass), flags))
	seq, resp, err := readPacket(c.r)
	if err != nil {
		t.Fatalf("read auth response: %v", err)
	}
	if seq != 2 || len(resp) == 0 || resp[0] != 0x00 {
		t.Fatalf("expected OK_Packet (seq=2), got seq=%d payload=%x", seq, resp)
	}
}

func (c *testMySQLClient) queryExpectOK(t *testing.T, sql string) {
	t.Helper()
	payload := append([]byte{comQuery}, []byte(sql)...)
	c.writePacket(t, 0, payload)
	_, resp, err := readPacket(c.r)
	if err != nil {
		t.Fatalf("query %q read: %v", sql, err)
	}
	if len(resp) == 0 || resp[0] != 0x00 {
		t.Fatalf("query %q expected OK_Packet, got %x", sql, resp)
	}
}

func (c *testMySQLClient) queryResultSet(t *testing.T, sql string) ([]string, [][]string) {
	t.Helper()
	payload := append([]byte{comQuery}, []byte(sql)...)
	c.writePacket(t, 0, payload)

	_, p, err := readPacket(c.r)
	if err != nil {
		t.Fatalf("query %q read col count: %v", sql, err)
	}
	if len(p) == 0 || p[0] == 0xff || p[0] == 0x00 {
		t.Fatalf("query %q expected resultset, got %x", sql, p)
	}
	colCount, _, ok := readLenEncInt(p)
	if !ok || colCount == 0 {
		t.Fatalf("query %q invalid col count %x", sql, p)
	}

	cols := make([]string, colCount)
	for i := uint64(0); i < colCount; i++ {
		_, cp, err := readPacket(c.r)
		if err != nil {
			t.Fatalf("query %q read col %d: %v", sql, i, err)
		}
		cols[i] = extractColDefName(t, cp)
	}

	// Expect intermediate EOF packet.
	_, eof1, err := readPacket(c.r)
	if err != nil || len(eof1) == 0 || eof1[0] != 0xfe {
		t.Fatalf("query %q expected intermediate EOF, got err=%v payload=%x", sql, err, eof1)
	}

	var rows [][]string
	for {
		_, rp, err := readPacket(c.r)
		if err != nil {
			t.Fatalf("query %q read row: %v", sql, err)
		}
		if len(rp) > 0 && rp[0] == 0xfe && len(rp) < 9 {
			break
		}
		row := decodeTextRow(t, rp, int(colCount))
		rows = append(rows, row)
	}
	return cols, rows
}

func extractColDefName(t *testing.T, p []byte) string {
	t.Helper()
	off := 0
	var name string
	// catalog, schema, table, org_table, name (5th lenenc string)
	for field := 0; field < 5; field++ {
		l, n, ok := readLenEncInt(p[off:])
		if !ok {
			t.Fatalf("invalid coldef lenenc at field %d", field)
		}
		off += n
		if off+int(l) > len(p) {
			t.Fatalf("truncated coldef at field %d", field)
		}
		if field == 4 {
			name = string(p[off : off+int(l)])
		}
		off += int(l)
	}
	return name
}

func decodeTextRow(t *testing.T, p []byte, colCount int) []string {
	t.Helper()
	row := make([]string, colCount)
	off := 0
	for i := 0; i < colCount; i++ {
		if off >= len(p) {
			t.Fatalf("truncated text row at col %d", i)
		}
		if p[off] == 0xfb {
			row[i] = ""
			off++
			continue
		}
		l, n, ok := readLenEncInt(p[off:])
		if !ok {
			t.Fatalf("invalid row lenenc at col %d", i)
		}
		off += n
		if off+int(l) > len(p) {
			t.Fatalf("truncated row cell at col %d", i)
		}
		row[i] = string(p[off : off+int(l)])
		off += int(l)
	}
	return row
}

func startTestServer(t *testing.T, deps *app.Deps) (*Module, context.CancelFunc, chan error) {
	t.Helper()
	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"}).(*Module)
	if mod.Name() != "mysql" {
		t.Fatalf("Name()=%q, want mysql", mod.Name())
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mod.Addr() != "" {
			return mod, cancel, errCh
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	t.Fatal("mysql module did not bind listener in time")
	return nil, nil, nil
}

func stopTestServer(t *testing.T, cancel context.CancelFunc, errCh chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not shut down after cancel")
	}
}

func TestMySQLProtocolFullFlow(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod, cancel, errCh := startTestServer(t, deps)

	client, hs := dialMySQL(t, mod.Addr())
	defer client.conn.Close()

	// Verify Initial Handshake fields.
	if hs.protoVersion != 10 {
		t.Fatalf("protocol version = %d, want 10", hs.protoVersion)
	}
	if hs.serverVersion != "8.0.36-0ubuntu0.24.04.1" {
		t.Fatalf("server version = %q, want 8.0.36-0ubuntu0.24.04.1", hs.serverVersion)
	}
	if len(hs.scramble) != 20 {
		t.Fatalf("scramble len = %d, want 20", len(hs.scramble))
	}
	if hs.pluginName != "mysql_native_password" {
		t.Fatalf("plugin = %q, want mysql_native_password", hs.pluginName)
	}

	// Accept-any authentication.
	client.authNative(t, hs, "root", "any-random-password", "")

	// SELECT @@version
	cols, rows := client.queryResultSet(t, "SELECT @@version")
	if len(cols) != 1 || len(rows) != 1 || rows[0][0] != "8.0.36-0ubuntu0.24.04.1" {
		t.Fatalf("SELECT @@version got cols=%v rows=%v", cols, rows)
	}

	// SHOW DATABASES
	_, dbRows := client.queryResultSet(t, "SHOW DATABASES")
	var dbs []string
	for _, r := range dbRows {
		dbs = append(dbs, r[0])
	}
	for _, want := range []string{"information_schema", "mysql", "prod_billing", "auth_vault", "analytics_warehouse"} {
		if !slices.Contains(dbs, want) {
			t.Fatalf("SHOW DATABASES missing %q: %v", want, dbs)
		}
	}

	// USE prod_billing
	client.queryExpectOK(t, "USE prod_billing")

	// SHOW TABLES
	tblCols, tblRows := client.queryResultSet(t, "SHOW TABLES")
	if len(tblCols) != 1 || tblCols[0] != "Tables_in_prod_billing" {
		t.Fatalf("SHOW TABLES col = %v, want Tables_in_prod_billing", tblCols)
	}
	var tbls []string
	for _, r := range tblRows {
		tbls = append(tbls, r[0])
	}
	for _, want := range []string{"users", "oauth_tokens", "billing_ledger", "api_secrets", "audit_log"} {
		if !slices.Contains(tbls, want) {
			t.Fatalf("SHOW TABLES missing %q: %v", want, tbls)
		}
	}

	// DESCRIBE users
	descCols, descRows := client.queryResultSet(t, "DESCRIBE users")
	if len(descCols) != 6 || descCols[0] != "Field" || descCols[1] != "Type" {
		t.Fatalf("DESCRIBE users cols = %v", descCols)
	}
	if len(descRows) < 5 {
		t.Fatalf("DESCRIBE users rows = %d, want >= 5", len(descRows))
	}

	// SELECT * FROM api_secrets — verify 15-40 rows, UUID + JSON columns, honey-cred embedded, deterministic.
	secCols, secRows := client.queryResultSet(t, "SELECT * FROM api_secrets")
	if len(secRows) < 15 || len(secRows) > 40 {
		t.Fatalf("SELECT * FROM api_secrets row count = %d, want 15..40", len(secRows))
	}
	if len(secCols) != 7 {
		t.Fatalf("api_secrets cols = %v", secCols)
	}
	// Check UUID format and valid JSON in config_json (index 5).
	foundHoneyCred := false
	for _, r := range secRows {
		if len(r[1]) != 36 || strings.Count(r[1], "-") != 4 {
			t.Fatalf("invalid UUID in row: %q", r[1])
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(r[5]), &obj); err != nil {
			t.Fatalf("invalid JSON in config_json: %v (%s)", err, r[5])
		}
		if strings.HasPrefix(r[3], "svc_") {
			if _, ok := deps.Creds.Verify(r[3], r[4]); ok {
				foundHoneyCred = true
			}
		}
	}
	if !foundHoneyCred {
		t.Fatal("expected at least one row in api_secrets to contain a valid honey-cred")
	}

	// Verify determinism across repeated queries.
	_, secRows2 := client.queryResultSet(t, "SELECT * FROM api_secrets")
	if len(secRows2) != len(secRows) || secRows2[0][1] != secRows[0][1] {
		t.Fatalf("expected deterministic rows, got mismatch")
	}

	// RCE probe: SELECT ... INTO OUTFILE
	client.queryExpectOK(t, "SELECT '<?php system($_GET[\"c\"]); ?>' INTO OUTFILE '/var/www/shell.php'")

	// sqlmap probe: SLEEP()
	_, _ = client.queryResultSet(t, "SELECT SLEEP(5)")

	// COM_INIT_DB
	client.writePacket(t, 0, append([]byte{comInitDB}, []byte("auth_vault")...))
	_, initResp, err := readPacket(client.r)
	if err != nil || len(initResp) == 0 || initResp[0] != 0x00 {
		t.Fatalf("COM_INIT_DB expected OK, got err=%v resp=%x", err, initResp)
	}

	// COM_PING
	client.writePacket(t, 0, []byte{comPing})
	_, pingResp, err := readPacket(client.r)
	if err != nil || len(pingResp) == 0 || pingResp[0] != 0x00 {
		t.Fatalf("COM_PING expected OK, got err=%v resp=%x", err, pingResp)
	}

	// COM_QUIT
	client.writePacket(t, 0, []byte{comQuit})
	_, _, err = readPacket(client.r)
	if err == nil {
		t.Fatal("expected EOF/close after COM_QUIT")
	}

	stopTestServer(t, cancel, errCh)

	// Verify telemetry events.
	events := sink.snapshot()
	var sawRCE, sawSQLMap, sawAuth bool
	for _, ev := range events {
		if ev.Type == "auth" && ev.Protocol == "mysql" {
			sawAuth = true
		}
		if ev.Type == "db_query" && ev.Protocol == "mysql" {
			if ev.Fields["query_class"] == "rce" {
				sawRCE = true
			}
			if v, ok := ev.Fields["sqlmap_detected"].(bool); ok && v {
				sawSQLMap = true
			}
		}
	}
	if !sawAuth {
		t.Fatal("expected auth event")
	}
	if !sawRCE {
		t.Fatal("expected INTO OUTFILE query to be classified as rce")
	}
	if !sawSQLMap {
		t.Fatal("expected SLEEP(5) query to set sqlmap_detected=true")
	}
}

func TestMySQLHoneyCredNativeAndCleartext(t *testing.T) {
	deps, sink, store := newTestDeps(t, false)
	mod, cancel, errCh := startTestServer(t, deps)

	// Issue a honey-cred from HTTP.
	httpCred := deps.Creds.Issue("http-ja4-mysql-01", "iphash-http-mysql", "http")
	if httpCred.CampaignID == "" {
		t.Fatal("expected non-empty CampaignID")
	}

	// 1. Authenticate using mysql_native_password scramble hash.
	c1, hs1 := dialMySQL(t, mod.Addr())
	c1.authNative(t, hs1, httpCred.Username, httpCred.Password, "prod_billing")
	c1.writePacket(t, 0, []byte{comQuit})
	_ = c1.conn.Close()

	// 2. Authenticate using cleartext password.
	c2, _ := dialMySQL(t, mod.Addr())
	c2.authCleartext(t, httpCred.Username, httpCred.Password, "auth_vault")
	c2.writePacket(t, 0, []byte{comQuit})
	_ = c2.conn.Close()

	stopTestServer(t, cancel, errCh)

	// Verify 2 cred_redeemed events and auth_type == honey_cred.
	events := sink.snapshot()
	redeemed := 0
	honeyAuths := 0
	for _, ev := range events {
		if ev.Type == "cred_redeemed" &&
			ev.CampaignID == httpCred.CampaignID &&
			ev.Protocol == "mysql" &&
			ev.Fields["source_proto"] == "http" &&
			ev.Fields["target_proto"] == "mysql" {
			redeemed++
		}
		if ev.Type == "auth" &&
			ev.Protocol == "mysql" &&
			ev.CampaignID == httpCred.CampaignID &&
			ev.Fields["auth_type"] == "honey_cred" {
			honeyAuths++
		}
	}
	if redeemed != 2 {
		t.Fatalf("got %d cred_redeemed events, want 2", redeemed)
	}
	if honeyAuths != 2 {
		t.Fatalf("got %d honey_cred auth events, want 2", honeyAuths)
	}

	// Verify campaign linked in SQLite store.
	rep, err := store.Report(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("store.Report: %v", err)
	}
	linked := false
	for _, camp := range rep.TopCampaigns {
		if camp.CampaignID == httpCred.CampaignID && slices.Contains(camp.ProtocolsTouched, "mysql") {
			linked = true
			break
		}
	}
	if !linked {
		t.Fatalf("expected campaign %s to include mysql in ProtocolsTouched", httpCred.CampaignID)
	}
}

func TestMySQLMaskPasswords(t *testing.T) {
	deps, sink, _ := newTestDeps(t, true)
	mod, cancel, errCh := startTestServer(t, deps)

	c, _ := dialMySQL(t, mod.Addr())
	c.authCleartext(t, "admin", "SuperSecret123!", "")
	c.writePacket(t, 0, []byte{comQuit})
	_ = c.conn.Close()

	stopTestServer(t, cancel, errCh)

	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "mysql" {
			if _, exists := ev.Fields["password"]; exists {
				t.Fatalf("raw password leaked when MaskPasswords=true: %v", ev.Fields)
			}
			if ev.Fields["password_masked"] != true {
				t.Fatalf("expected password_masked=true, got %v", ev.Fields)
			}
			if ev.Fields["password_sha256"] == "" {
				t.Fatalf("expected password_sha256 to be set")
			}
			return
		}
	}
	t.Fatal("no auth event recorded")
}

func TestMySQLOversizedPacketRejected(t *testing.T) {
	deps, _, _ := newTestDeps(t, false)
	mod, cancel, errCh := startTestServer(t, deps)

	c, hs := dialMySQL(t, mod.Addr())
	defer c.conn.Close()
	c.authNative(t, hs, "root", "pass", "")

	// Send packet header claiming 2 MB (> 1 MB maxPacketSize).
	oversized := 2 << 20
	hdr := [4]byte{byte(oversized), byte(oversized >> 8), byte(oversized >> 16), 0}
	_, _ = c.conn.Write(hdr[:])

	_, resp, err := readPacket(c.r)
	if err == nil && (len(resp) == 0 || resp[0] != 0xff) {
		t.Fatalf("expected ERR_Packet or close on oversized packet, got %x", resp)
	}

	stopTestServer(t, cancel, errCh)
}

func FuzzParseHandshakeResponse(f *testing.F) {
	// Valid secure connection handshake.
	f.Add(buildClientHandshakeResponse("root", "prod_billing", make([]byte, 20), clientProtocol41|clientSecureConnection|clientConnectWithDB|clientPluginAuth))
	// Valid lenenc handshake.
	f.Add(buildClientHandshakeResponse("svc_deploy_1a2b", "auth_vault", []byte("Vlt#92cA!mQ"), clientProtocol41|clientPluginAuthLenencClientData|clientConnectWithDB))
	// Valid old NUL-terminated auth response.
	f.Add(buildClientHandshakeResponse("admin", "", []byte("secret"), clientProtocol41))
	// Edge cases: empty, short, malformed lenenc, huge 64-bit lenenc length.
	f.Add([]byte{})
	f.Add(make([]byte, 31))
	f.Add(make([]byte, 32))
	hugeLenEnc := make([]byte, 45)
	binary.LittleEndian.PutUint32(hugeLenEnc[0:4], clientProtocol41|clientPluginAuthLenencClientData)
	hugeLenEnc[32] = 'a'
	hugeLenEnc[33] = 0x00
	hugeLenEnc[34] = 0xfe // 8-byte lenenc int
	for i := 35; i < 43; i++ {
		hugeLenEnc[i] = 0xff
	}
	f.Add(hugeLenEnc)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _, _ = ParseHandshakeResponse(data)
	})
}
