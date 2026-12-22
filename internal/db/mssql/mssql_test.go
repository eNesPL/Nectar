package mssql

import (
	"bytes"
	"context"
	"encoding/binary"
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
	"github.com/nectar-honeypot/nectar/internal/identity"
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
	id := &identity.Identity{
		Persona:  "web-app-stack",
		Hostname: "sql-prod-01.acme.internal",
		Domain:   "acme.internal",
	}

	deps := &app.Deps{
		Cfg:      cfg,
		Identity: id,
		Seeder:   seeder,
		Gen:      eng,
		Sink:     sink,
		Store:    store,
		Creds:    creds,
		Limits:   lim,
		Tracker:  classify.NewTracker(),
	}
	return deps, sink, store
}

// encodeTDSPassword applies MS-TDS 2.2.6.4 obfuscation: swap nibbles then XOR 0xA5.
func encodeTDSPassword(s string) []byte {
	raw := encodeUTF16LE(s)
	out := make([]byte, len(raw))
	for i, b := range raw {
		swapped := ((b << 4) & 0xF0) | ((b >> 4) & 0x0F)
		out[i] = swapped ^ 0xA5
	}
	return out
}

// buildLogin7Packet builds a valid TDS 7.4 LOGIN7 payload for testing.
func buildLogin7Packet(host, user, pass, appName, dbName string) []byte {
	const headerLen = 94 // TDS 7.4 fixed header size
	var varData bytes.Buffer

	type fieldEntry struct {
		pos  int
		data []byte
		cch  uint16
	}
	hostBytes := encodeUTF16LE(host)
	userBytes := encodeUTF16LE(user)
	passBytes := encodeTDSPassword(pass)
	appBytes := encodeUTF16LE(appName)
	dbBytes := encodeUTF16LE(dbName)

	hdr := make([]byte, headerLen)
	binary.LittleEndian.PutUint32(hdr[4:8], 0x74000004)  // TDS 7.4
	binary.LittleEndian.PutUint32(hdr[8:12], 4096)       // PacketSize
	binary.LittleEndian.PutUint32(hdr[12:16], 0x07000000)

	entries := []fieldEntry{
		{pos: 36, data: hostBytes, cch: uint16(len(hostBytes) / 2)},
		{pos: 40, data: userBytes, cch: uint16(len(userBytes) / 2)},
		{pos: 44, data: passBytes, cch: uint16(len(passBytes) / 2)},
		{pos: 48, data: appBytes, cch: uint16(len(appBytes) / 2)},
		{pos: 68, data: dbBytes, cch: uint16(len(dbBytes) / 2)},
	}

	for _, e := range entries {
		off := uint16(headerLen + varData.Len())
		binary.LittleEndian.PutUint16(hdr[e.pos:e.pos+2], off)
		binary.LittleEndian.PutUint16(hdr[e.pos+2:e.pos+4], e.cch)
		varData.Write(e.data)
	}

	total := headerLen + varData.Len()
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(total))

	out := make([]byte, 0, total)
	out = append(out, hdr...)
	out = append(out, varData.Bytes()...)
	return out
}

// buildSQLBatchWithAllHeaders builds a TDS 7.2+ SQL Batch payload with ALL_HEADERS (22 bytes).
func buildSQLBatchWithAllHeaders(query string) []byte {
	var buf bytes.Buffer
	var tmp4 [4]byte
	var tmp2 [2]byte
	// TotalLength = 22
	binary.LittleEndian.PutUint32(tmp4[:], 22)
	buf.Write(tmp4[:])
	// HeaderLength = 18
	binary.LittleEndian.PutUint32(tmp4[:], 18)
	buf.Write(tmp4[:])
	// HeaderType = 0x0002 (TransactionDescriptor)
	binary.LittleEndian.PutUint16(tmp2[:], 0x0002)
	buf.Write(tmp2[:])
	// TransactionDescriptor (8 bytes) + OutstandingRequestCount (4 bytes)
	buf.Write(make([]byte, 12))
	// UTF-16LE SQL text
	buf.Write(encodeUTF16LE(query))
	return buf.Bytes()
}

func TestParseLogin7RoundTrip(t *testing.T) {
	payload := buildLogin7Packet("workstation-01", "sa", "P@ssw0rd!2026", "sqlcmd", "prod_billing")
	user, pass, appName, dbName, err := ParseLogin7(payload)
	if err != nil {
		t.Fatalf("ParseLogin7 error: %v", err)
	}
	if user != "sa" {
		t.Errorf("user = %q, want sa", user)
	}
	if pass != "P@ssw0rd!2026" {
		t.Errorf("pass = %q, want P@ssw0rd!2026", pass)
	}
	if appName != "sqlcmd" {
		t.Errorf("appName = %q, want sqlcmd", appName)
	}
	if dbName != "prod_billing" {
		t.Errorf("dbName = %q, want prod_billing", dbName)
	}
}

func TestFullTDSSessionSAAndRCE(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 1433}).(*Module)
	if mod.Name() != "mssql" {
		t.Fatalf("Name() = %q, want mssql", mod.Name())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, server)
	}()

	// 1. Pre-Login (0x12)
	preLoginReq := []byte{preLoginTerminator}
	if _, err := writeTDSMessage(client, packetPreLogin, 0, preLoginReq); err != nil {
		t.Fatalf("write Pre-Login: %v", err)
	}
	resp, err := readTDSMessage(client)
	if err != nil {
		t.Fatalf("read Pre-Login resp: %v", err)
	}
	if resp.pktType != packetTabularResp {
		t.Fatalf("Pre-Login resp type = 0x%02x, want 0x04", resp.pktType)
	}
	// Verify VERSION 16.0.4135 and ENCRYPT_NOT_SUP (0x02) in Pre-Login response.
	if len(resp.payload) < 39 {
		t.Fatalf("Pre-Login resp payload too short: %d", len(resp.payload))
	}
	var gotMajor, gotMinor byte
	var gotBuild uint16
	var gotEnc byte
	for pos := 0; pos < len(resp.payload); {
		tok := resp.payload[pos]
		if tok == preLoginTerminator {
			break
		}
		off := int(binary.BigEndian.Uint16(resp.payload[pos+1 : pos+3]))
		ln := int(binary.BigEndian.Uint16(resp.payload[pos+3 : pos+5]))
		if tok == preLoginVersion && ln >= 4 && off+ln <= len(resp.payload) {
			gotMajor = resp.payload[off]
			gotMinor = resp.payload[off+1]
			gotBuild = binary.BigEndian.Uint16(resp.payload[off+2 : off+4])
		}
		if tok == preLoginEncryption && ln >= 1 && off+ln <= len(resp.payload) {
			gotEnc = resp.payload[off]
		}
		pos += 5
	}
	if gotMajor != 16 || gotMinor != 0 || gotBuild != 4135 {
		t.Fatalf("Pre-Login version = %d.%d.%d, want 16.0.4135", gotMajor, gotMinor, gotBuild)
	}
	if gotEnc != encryptNotSup {
		t.Fatalf("Pre-Login encryption = 0x%02x, want 0x02 (ENCRYPT_NOT_SUP)", gotEnc)
	}

	// 2. TDS7 Login (0x10) as sa
	loginPayload := buildLogin7Packet("attacker-host", "sa", "Summer2026!", "impacket-mssqlclient", "master")
	if _, err := writeTDSMessage(client, packetTDS7Login, 0, loginPayload); err != nil {
		t.Fatalf("write Login7: %v", err)
	}
	resp, err = readTDSMessage(client)
	if err != nil {
		t.Fatalf("read Login7 resp: %v", err)
	}
	if resp.pktType != packetTabularResp {
		t.Fatalf("Login7 resp type = 0x%02x, want 0x04", resp.pktType)
	}
	if !bytes.Contains(resp.payload, []byte{tokenEnvChange}) ||
		!bytes.Contains(resp.payload, []byte{tokenLoginAck}) ||
		!bytes.Contains(resp.payload, []byte{tokenDone}) {
		t.Fatalf("Login7 response missing expected ENVCHANGE/LOGINACK/DONE tokens")
	}

	// 3. SQL Batch (0x01): EXEC xp_cmdshell 'whoami'
	batchPayload := buildSQLBatchWithAllHeaders("EXEC xp_cmdshell 'whoami'")
	if _, err := writeTDSMessage(client, packetSQLBatch, 0, batchPayload); err != nil {
		t.Fatalf("write SQLBatch: %v", err)
	}
	resp, err = readTDSMessage(client)
	if err != nil {
		t.Fatalf("read SQLBatch resp: %v", err)
	}
	if resp.pktType != packetTabularResp {
		t.Fatalf("SQLBatch resp type = 0x%02x, want 0x04", resp.pktType)
	}
	if len(resp.payload) == 0 || resp.payload[0] != tokenColMetaData {
		t.Fatalf("expected COLMETADATA (0x81) at start of xp_cmdshell result, got 0x%02x", resp.payload[0])
	}
	if !bytes.Contains(resp.payload, encodeUTF16LE("nt service\\mssqlserver")) {
		t.Fatalf("expected simulated whoami output in ROW payload")
	}

	// 4. SQL Batch: sp_configure & SELECT * & DROP DATABASE
	for _, q := range []string{
		"EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;",
		"SELECT * FROM dbo.users",
		"DROP DATABASE prod_billing",
	} {
		if _, err := writeTDSMessage(client, packetSQLBatch, 0, buildSQLBatchWithAllHeaders(q)); err != nil {
			t.Fatalf("write SQLBatch %q: %v", q, err)
		}
		if _, err := readTDSMessage(client); err != nil {
			t.Fatalf("read SQLBatch %q: %v", q, err)
		}
	}

	_ = client.Close()
	<-done

	var sawAuthSA, sawRCE, sawDump, sawDrop bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "mssql" {
			if ev.Fields["username"] == "sa" && ev.Fields["password"] == "Summer2026!" && ev.Fields["username_class"] == "root" {
				sawAuthSA = true
			}
		}
		if ev.Type == "db_query" && ev.Protocol == "mssql" {
			switch ev.Fields["query_class"] {
			case "rce":
				if q, _ := ev.Fields["query"].(string); strings.Contains(q, "xp_cmdshell") {
					sawRCE = true
				}
			case "dump":
				sawDump = true
			case "drop":
				sawDrop = true
			}
		}
	}
	if !sawAuthSA {
		t.Errorf("expected auth event for sa with decoded password")
	}
	if !sawRCE {
		t.Errorf("expected db_query event classified as rce for xp_cmdshell")
	}
	if !sawDump {
		t.Errorf("expected db_query event classified as dump for SELECT *")
	}
	if !sawDrop {
		t.Errorf("expected db_query event classified as drop for DROP DATABASE")
	}
}

func TestHoneyCredRedemptionAndCampaignLink(t *testing.T) {
	deps, sink, store := newTestDeps(t, true)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 1433}).(*Module)

	// Issue honey-cred from HTTP, then use it to log into MSSQL.
	cred := deps.Creds.Issue("http:ja4_campaign_mssql", "iphash_origin", "http")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, server)
	}()

	// Pre-Login
	if _, err := writeTDSMessage(client, packetPreLogin, 0, []byte{preLoginTerminator}); err != nil {
		t.Fatalf("write Pre-Login: %v", err)
	}
	if _, err := readTDSMessage(client); err != nil {
		t.Fatalf("read Pre-Login: %v", err)
	}

	// Login7 with honey-cred
	loginPayload := buildLogin7Packet("agent-01", cred.Username, cred.Password, "go-mssqldb", "customer_vault")
	if _, err := writeTDSMessage(client, packetTDS7Login, 0, loginPayload); err != nil {
		t.Fatalf("write Login7: %v", err)
	}
	if _, err := readTDSMessage(client); err != nil {
		t.Fatalf("read Login7: %v", err)
	}

	_ = client.Close()
	<-done

	var sawAuth, sawRedeemed bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "mssql" {
			sawAuth = true
			if ev.Fields["auth_type"] != "honey_cred" {
				t.Errorf("auth_type = %v, want honey_cred", ev.Fields["auth_type"])
			}
			if ev.Fields["password_masked"] != true {
				t.Errorf("expected password_masked=true when MaskPasswords is enabled")
			}
			if _, hasRaw := ev.Fields["password"]; hasRaw {
				t.Errorf("raw password should not be present when MaskPasswords is enabled")
			}
			if ev.CampaignID != cred.CampaignID {
				t.Errorf("CampaignID = %q, want %q", ev.CampaignID, cred.CampaignID)
			}
		}
		if ev.Type == "cred_redeemed" && ev.Protocol == "mssql" {
			sawRedeemed = true
		}
	}
	if !sawAuth || !sawRedeemed {
		t.Fatalf("expected sawAuth=%v and sawRedeemed=%v", sawAuth, sawRedeemed)
	}

	camps, err := store.ListCampaigns(10)
	if err != nil {
		t.Fatalf("ListCampaigns: %v", err)
	}
	foundMSSQL := false
	for _, camp := range camps {
		if camp.CampaignID != cred.CampaignID {
			continue
		}
		for _, p := range camp.ProtocolsTouched {
			if p == "mssql" {
				foundMSSQL = true
				break
			}
		}
	}
	if !foundMSSQL {
		t.Fatalf("expected mssql in campaign %q protocols_touched, got %+v", cred.CampaignID, camps)
	}
}

func TestStartAndStopListener(t *testing.T) {
	deps, _, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for mod.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	addr := mod.Addr()
	if addr == "" {
		cancel()
		t.Fatalf("module did not bind address in time")
	}

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		cancel()
		t.Fatalf("dial %s: %v", addr, err)
	}
	_, _ = writeTDSMessage(conn, packetPreLogin, 0, []byte{preLoginTerminator})
	resp, err := readTDSMessage(conn)
	_ = conn.Close()
	if err != nil || resp.pktType != packetTabularResp {
		cancel()
		t.Fatalf("Pre-Login over TCP failed: pktType=0x%02x err=%v", resp.pktType, err)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Start did not exit after cancel")
	}
}

func FuzzParseLogin7(f *testing.F) {
	f.Add(buildLogin7Packet("host", "sa", "secret123", "sqlcmd", "master"))
	f.Add(buildLogin7Packet("", "", "", "", ""))
	f.Add([]byte{})
	f.Add(make([]byte, 71))
	f.Add(make([]byte, 72))
	// Out-of-bounds offset/length stress seed.
	oob := make([]byte, 94)
	binary.LittleEndian.PutUint16(oob[40:42], 0xFFFF)
	binary.LittleEndian.PutUint16(oob[42:44], 0xFFFF)
	f.Add(oob)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _, _, _ = ParseLogin7(data)
	})
}
