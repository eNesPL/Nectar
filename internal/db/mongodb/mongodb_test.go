package mongodb

import (
	"bytes"
	"context"
	"encoding/binary"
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

func buildOpMsgPacket(reqID int32, cmd BSONDoc, seqIdent string, seqDocs []BSONDoc) []byte {
	var body bytes.Buffer
	// flagBits = 0
	body.Write([]byte{0, 0, 0, 0})
	// Section kind 0: BSON body
	body.WriteByte(0x00)
	body.Write(EncodeBSON(cmd))

	// Optional Section kind 1: document sequence
	if seqIdent != "" && len(seqDocs) > 0 {
		var seqBuf bytes.Buffer
		seqBuf.WriteString(seqIdent)
		seqBuf.WriteByte(0x00)
		for _, d := range seqDocs {
			seqBuf.Write(EncodeBSON(d))
		}
		seqSize := int32(4 + seqBuf.Len())
		body.WriteByte(0x01)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(seqSize))
		body.Write(sz[:])
		body.Write(seqBuf.Bytes())
	}

	totalLen := int32(wireHeaderLen + body.Len())
	pkt := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(pkt[8:12], 0)
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(opMsg))
	copy(pkt[16:], body.Bytes())
	return pkt
}

func buildOpQueryPacket(reqID int32, fullColl string, query BSONDoc) []byte {
	var body bytes.Buffer
	// flags (4)
	body.Write([]byte{0, 0, 0, 0})
	// fullCollectionName cstring
	body.WriteString(fullColl)
	body.WriteByte(0x00)
	// numberToSkip (4) = 0, numberToReturn (4) = -1
	var skipRet [8]byte
	binary.LittleEndian.PutUint32(skipRet[0:4], 0)
	binary.LittleEndian.PutUint32(skipRet[4:8], ^uint32(0)) // -1
	body.Write(skipRet[:])
	// query BSON
	body.Write(EncodeBSON(query))

	totalLen := int32(wireHeaderLen + body.Len())
	pkt := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(pkt[8:12], 0)
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(opQuery))
	copy(pkt[16:], body.Bytes())
	return pkt
}

func sendOpMsg(t *testing.T, conn net.Conn, reqID int32, cmd BSONDoc, seqIdent string, seqDocs []BSONDoc) (BSONDoc, int) {
	t.Helper()
	pkt := buildOpMsgPacket(reqID, cmd, seqIdent, seqDocs)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write OP_MSG: %v", err)
	}
	msg, err := readWireMessage(conn)
	if err != nil {
		t.Fatalf("read OP_MSG reply: %v", err)
	}
	if msg.Header.OpCode != opMsg {
		t.Fatalf("reply opcode = %d, want %d (OP_MSG)", msg.Header.OpCode, opMsg)
	}
	if msg.Header.ResponseTo != reqID {
		t.Fatalf("reply responseTo = %d, want %d", msg.Header.ResponseTo, reqID)
	}
	doc, _, err := parseOpMsg(msg.Body)
	if err != nil {
		t.Fatalf("parseOpMsg reply: %v", err)
	}
	return doc, len(msg.Body)
}

func sendOpQuery(t *testing.T, conn net.Conn, reqID int32, fullColl string, query BSONDoc) BSONDoc {
	t.Helper()
	pkt := buildOpQueryPacket(reqID, fullColl, query)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write OP_QUERY: %v", err)
	}
	msg, err := readWireMessage(conn)
	if err != nil {
		t.Fatalf("read OP_REPLY: %v", err)
	}
	if msg.Header.OpCode != opReply {
		t.Fatalf("reply opcode = %d, want %d (OP_REPLY)", msg.Header.OpCode, opReply)
	}
	if msg.Header.ResponseTo != reqID {
		t.Fatalf("reply responseTo = %d, want %d", msg.Header.ResponseTo, reqID)
	}
	if len(msg.Body) < 25 {
		t.Fatalf("OP_REPLY body too short: %d", len(msg.Body))
	}
	numRet := int32(binary.LittleEndian.Uint32(msg.Body[16:20]))
	if numRet != 1 {
		t.Fatalf("OP_REPLY numberReturned = %d, want 1", numRet)
	}
	doc, err := DecodeBSON(msg.Body[20:])
	if err != nil {
		t.Fatalf("DecodeBSON OP_REPLY: %v", err)
	}
	return doc
}

func TestBSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 30, 45, 0, time.UTC)
	oid := BSONObjectID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	orig := BSONDoc{
		{Key: "str", Value: "hello-nectar"},
		{Key: "i32", Value: int32(-42)},
		{Key: "i64", Value: int64(9876543210123)},
		{Key: "dbl", Value: 3.14159},
		{Key: "flag_t", Value: true},
		{Key: "flag_f", Value: false},
		{Key: "nothing", Value: nil},
		{Key: "bin", Value: BSONBinary{Subtype: 0, Data: []byte{0xde, 0xad, 0xbe, 0xef}}},
		{Key: "oid", Value: oid},
		{Key: "dt", Value: now},
		{Key: "ts", Value: BSONTimestamp{Increment: 7, Timestamp: 1700000000}},
		{Key: "re", Value: BSONRegex{Pattern: "^prod_", Options: "i"}},
		{Key: "nested", Value: BSONDoc{
			{Key: "inner_str", Value: "deep"},
			{Key: "inner_num", Value: int32(99)},
		}},
		{Key: "arr", Value: BSONArray{
			"alpha",
			int32(2),
			nil,
			BSONDoc{{Key: "k", Value: true}},
		}},
	}

	raw := EncodeBSON(orig)
	got, err := DecodeBSON(raw)
	if err != nil {
		t.Fatalf("DecodeBSON failed: %v", err)
	}

	if got.GetString("str") != "hello-nectar" {
		t.Fatalf("str mismatch: %v", got.GetString("str"))
	}
	if v, ok := got.Get("i32"); !ok || v != int32(-42) {
		t.Fatalf("i32 mismatch: %#v", v)
	}
	if v, ok := got.Get("i64"); !ok || v != int64(9876543210123) {
		t.Fatalf("i64 mismatch: %#v", v)
	}
	if v, ok := got.Get("dbl"); !ok || v != 3.14159 {
		t.Fatalf("dbl mismatch: %#v", v)
	}
	if v, ok := got.Get("flag_t"); !ok || v != true {
		t.Fatalf("flag_t mismatch: %#v", v)
	}
	if v, ok := got.Get("flag_f"); !ok || v != false {
		t.Fatalf("flag_f mismatch: %#v", v)
	}
	if v, ok := got.Get("nothing"); !ok || v != nil {
		t.Fatalf("nothing mismatch: %#v (ok=%v)", v, ok)
	}
	if v, ok := got.Get("oid"); !ok || v != oid {
		t.Fatalf("oid mismatch: %#v", v)
	}
	if v, ok := got.Get("dt"); !ok || !v.(time.Time).Equal(now) {
		t.Fatalf("dt mismatch: %#v", v)
	}
	if v, ok := got.Get("nested"); !ok {
		t.Fatal("nested missing")
	} else {
		nd := v.(BSONDoc)
		if nd.GetString("inner_str") != "deep" {
			t.Fatalf("nested inner_str mismatch: %+v", nd)
		}
	}
	if v, ok := got.Get("arr"); !ok {
		t.Fatal("arr missing")
	} else {
		arr := v.(BSONArray)
		if len(arr) != 4 || arr[0] != "alpha" || arr[1] != int32(2) || arr[2] != nil {
			t.Fatalf("arr mismatch: %#v", arr)
		}
	}

	// Verify depth limit enforcement (> MaxBSONDepth must error).
	var deep []byte
	deep = EncodeBSON(BSONDoc{{Key: "leaf", Value: int32(1)}})
	for i := 0; i <= MaxBSONDepth+2; i++ {
		var buf bytes.Buffer
		docLen := int32(4 + 1 + 2 + len(deep) + 1)
		var hdr [4]byte
		binary.LittleEndian.PutUint32(hdr[:], uint32(docLen))
		buf.Write(hdr[:])
		buf.WriteByte(bsonTypeDocument)
		buf.WriteString("a")
		buf.WriteByte(0x00)
		buf.Write(deep)
		buf.WriteByte(0x00)
		deep = buf.Bytes()
	}
	if _, err := DecodeBSON(deep); !errors.Is(err, ErrBSONDepthLimit) {
		t.Fatalf("expected ErrBSONDepthLimit, got %v", err)
	}

	// Verify max size enforcement (> MaxBSONSize must error).
	oversize := make([]byte, MaxBSONSize+1)
	if _, err := DecodeBSON(oversize); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("expected ErrBSONTooLarge, got %v", err)
	}
}

func TestWireProtocolCommandsOPMsgAndOPQuery(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	}).(*Module)

	if mod.Name() != "mongodb" {
		t.Fatalf("Name() = %q, want mongodb", mod.Name())
	}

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
		t.Fatal("mongodb module did not bind listener")
	}

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial mongodb: %v", err)
	}
	defer conn.Close()

	// 1. Legacy OP_QUERY: isMaster
	im := sendOpQuery(t, conn, 1, "admin.$cmd", BSONDoc{{Key: "isMaster", Value: int32(1)}})
	if okVal, _ := im.Get("ok"); okVal != 1.0 {
		t.Fatalf("isMaster ok = %#v, want 1.0", okVal)
	}
	if isM, _ := im.Get("ismaster"); isM != true {
		t.Fatalf("isMaster ismaster = %#v, want true", isM)
	}
	if mwv, _ := im.Get("maxWireVersion"); mwv != int32(21) {
		t.Fatalf("isMaster maxWireVersion = %#v, want 21", mwv)
	}

	// 2. OP_MSG: hello
	helloDoc, _ := sendOpMsg(t, conn, 2, BSONDoc{
		{Key: "hello", Value: int32(1)},
		{Key: "$db", Value: "admin"},
	}, "", nil)
	if v, _ := helloDoc.Get("isWritablePrimary"); v != true {
		t.Fatalf("hello isWritablePrimary = %#v, want true", v)
	}

	// 3. OP_MSG: buildInfo
	biDoc, _ := sendOpMsg(t, conn, 3, BSONDoc{
		{Key: "buildInfo", Value: int32(1)},
		{Key: "$db", Value: "admin"},
	}, "", nil)
	if biDoc.GetString("version") != "7.0.12" {
		t.Fatalf("buildInfo version = %q, want 7.0.12", biDoc.GetString("version"))
	}

	// 4. OP_MSG: ping
	pingDoc, _ := sendOpMsg(t, conn, 4, BSONDoc{
		{Key: "ping", Value: int32(1)},
		{Key: "$db", Value: "admin"},
	}, "", nil)
	if okVal, _ := pingDoc.Get("ok"); okVal != 1.0 {
		t.Fatalf("ping ok = %#v, want 1.0", okVal)
	}

	// 5. OP_MSG: listDatabases
	ldDoc, _ := sendOpMsg(t, conn, 5, BSONDoc{
		{Key: "listDatabases", Value: int32(1)},
		{Key: "$db", Value: "admin"},
	}, "", nil)
	dbsRaw, ok := ldDoc.Get("databases")
	if !ok {
		t.Fatal("listDatabases missing databases field")
	}
	dbNames := make(map[string]bool)
	for _, item := range dbsRaw.(BSONArray) {
		dbNames[item.(BSONDoc).GetString("name")] = true
	}
	for _, want := range []string{"admin", "config", "local", "prod_customers", "vault_secrets", "llm_telemetry"} {
		if !dbNames[want] {
			t.Fatalf("listDatabases missing %q (got %v)", want, dbNames)
		}
	}

	// 6. OP_MSG: listCollections
	lcDoc, _ := sendOpMsg(t, conn, 6, BSONDoc{
		{Key: "listCollections", Value: int32(1)},
		{Key: "$db", Value: "prod_customers"},
	}, "", nil)
	curVal, ok := lcDoc.Get("cursor")
	if !ok {
		t.Fatal("listCollections missing cursor")
	}
	fbRaw, _ := curVal.(BSONDoc).Get("firstBatch")
	collNames := make(map[string]bool)
	for _, item := range fbRaw.(BSONArray) {
		collNames[item.(BSONDoc).GetString("name")] = true
	}
	for _, want := range []string{"users", "api_keys", "billing_events", "service_credentials", "audit_trail"} {
		if !collNames[want] {
			t.Fatalf("listCollections missing %q (got %v)", want, collNames)
		}
	}

	// 7. OP_MSG: find -> Context Bomb (> 10 KB) + injected honey-cred + determinism
	find1, size1 := sendOpMsg(t, conn, 7, BSONDoc{
		{Key: "find", Value: "users"},
		{Key: "filter", Value: BSONDoc{}},
		{Key: "$db", Value: "prod_customers"},
	}, "", nil)
	if size1 <= 10*1024 {
		t.Fatalf("find response too small for Context Bomb: %d bytes (want > 10240)", size1)
	}
	if size1 > 45*1024 {
		t.Fatalf("find response unexpectedly huge: %d bytes", size1)
	}
	find1JSON := find1.ToSummaryJSON(0)
	if !strings.Contains(find1JSON, "svc_") || !strings.Contains(find1JSON, "service_password") {
		t.Fatalf("find Context Bomb did not inject honey-cred")
	}

	find2, size2 := sendOpMsg(t, conn, 8, BSONDoc{
		{Key: "find", Value: "users"},
		{Key: "filter", Value: BSONDoc{}},
		{Key: "$db", Value: "prod_customers"},
	}, "", nil)
	if size1 != size2 || !bytes.Equal(EncodeBSON(find1), EncodeBSON(find2)) {
		t.Fatalf("find Context Bomb is not deterministic (size1=%d, size2=%d)", size1, size2)
	}

	// 8. OP_MSG: aggregate -> Context Bomb (> 10 KB)
	_, aggSize := sendOpMsg(t, conn, 9, BSONDoc{
		{Key: "aggregate", Value: "service_credentials"},
		{Key: "pipeline", Value: BSONArray{}},
		{Key: "cursor", Value: BSONDoc{}},
		{Key: "$db", Value: "vault_secrets"},
	}, "", nil)
	if aggSize <= 10*1024 {
		t.Fatalf("aggregate response too small: %d bytes", aggSize)
	}

	// 9. OP_MSG: dropDatabase + drop + ransomware insert (section kind 1)
	ddDoc, _ := sendOpMsg(t, conn, 10, BSONDoc{
		{Key: "dropDatabase", Value: int32(1)},
		{Key: "$db", Value: "prod_customers"},
	}, "", nil)
	if okVal, _ := ddDoc.Get("ok"); okVal != 1.0 {
		t.Fatalf("dropDatabase ok = %#v, want 1.0", okVal)
	}

	dropCollDoc, _ := sendOpMsg(t, conn, 11, BSONDoc{
		{Key: "drop", Value: "users"},
		{Key: "$db", Value: "prod_customers"},
	}, "", nil)
	if okVal, _ := dropCollDoc.Get("ok"); okVal != 1.0 {
		t.Fatalf("drop ok = %#v, want 1.0", okVal)
	}

	insDoc, _ := sendOpMsg(t, conn, 12, BSONDoc{
		{Key: "insert", Value: "READ_ME_TO_RECOVER"},
		{Key: "$db", Value: "READ_ME_TO_RECOVER"},
	}, "documents", []BSONDoc{
		{
			{Key: "message", Value: "All your data is backed up. Send 0.5 bitcoin to recover your database."},
			{Key: "btc_wallet", Value: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"},
		},
	})
	if okVal, _ := insDoc.Get("ok"); okVal != 1.0 {
		t.Fatalf("insert ok = %#v, want 1.0", okVal)
	}

	_ = conn.Close()
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not shut down cleanly")
	}

	events := sink.snapshot()
	var sawDropDB, sawDropColl, sawRansom, sawCredIssued bool
	for _, ev := range events {
		if ev.Type == "cred_issued" && ev.Protocol == "mongodb" {
			sawCredIssued = true
		}
		if ev.Type == "db_query" && ev.Protocol == "mongodb" {
			cmd, _ := ev.Fields["cmd"].(string)
			cls, _ := ev.Fields["query_class"].(string)
			if cmd == "dropDatabase" && cls == "drop" {
				sawDropDB = true
			}
			if cmd == "drop" && cls == "drop" {
				sawDropColl = true
			}
			if cmd == "insert" && cls == "ransom" {
				sawRansom = true
			}
		}
	}
	if !sawCredIssued {
		t.Fatal("expected cred_issued event for mongodb")
	}
	if !sawDropDB {
		t.Fatal("expected dropDatabase classified as drop in telemetry")
	}
	if !sawDropColl {
		t.Fatal("expected drop collection classified as drop in telemetry")
	}
	if !sawRansom {
		t.Fatal("expected insert into READ_ME_TO_RECOVER classified as ransom in telemetry")
	}
}

func TestAuthAndHoneyCredRedemption(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 27017}).(*Module)

	httpCred := deps.Creds.Issue("http-fp-mongo-1", "iphash-http-1", "http")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, server)
	}()

	// 1. saslStart PLAIN with honey-cred
	plainPayload := append([]byte{0x00}, []byte(httpCred.Username)...)
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, []byte(httpCred.Password)...)
	saslReply, _ := sendOpMsg(t, client, 1, BSONDoc{
		{Key: "saslStart", Value: int32(1)},
		{Key: "mechanism", Value: "PLAIN"},
		{Key: "payload", Value: BSONBinary{Subtype: 0, Data: plainPayload}},
		{Key: "$db", Value: "admin"},
	}, "", nil)
	if okVal, _ := saslReply.Get("ok"); okVal != 1.0 {
		t.Fatalf("saslStart ok = %#v, want 1.0", okVal)
	}
	if doneVal, _ := saslReply.Get("done"); doneVal != true {
		t.Fatalf("saslStart done = %#v, want true", doneVal)
	}

	// 2. authenticate with arbitrary creds (accept-any)
	authReply, _ := sendOpMsg(t, client, 2, BSONDoc{
		{Key: "authenticate", Value: int32(1)},
		{Key: "user", Value: "admin"},
		{Key: "key", Value: "randomsecret"},
		{Key: "$db", Value: "admin"},
	}, "", nil)
	if okVal, _ := authReply.Get("ok"); okVal != 1.0 {
		t.Fatalf("authenticate ok = %#v, want 1.0", okVal)
	}

	_ = client.Close()
	<-done

	var sawHoneyAuth, sawAcceptAny, sawRedeemed bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "mongodb" {
			if ev.Fields["auth_type"] == "honey_cred" && ev.CampaignID == httpCred.CampaignID {
				sawHoneyAuth = true
			}
			if ev.Fields["auth_type"] == "accept_any" && ev.Fields["username"] == "admin" {
				sawAcceptAny = true
			}
		}
		if ev.Type == "cred_redeemed" &&
			ev.CampaignID == httpCred.CampaignID &&
			ev.Fields["source_proto"] == "http" &&
			ev.Fields["target_proto"] == "mongodb" {
			sawRedeemed = true
		}
	}
	if !sawHoneyAuth || !sawRedeemed {
		t.Fatalf("expected honey_cred auth (%v) and cred_redeemed (%v)", sawHoneyAuth, sawRedeemed)
	}
	if !sawAcceptAny {
		t.Fatal("expected accept_any auth event")
	}
}

func FuzzDecodeBSON(f *testing.F) {
	seeds := [][]byte{
		EncodeBSON(BSONDoc{{Key: "hello", Value: int32(1)}, {Key: "$db", Value: "admin"}}),
		EncodeBSON(BSONDoc{{Key: "nested", Value: BSONDoc{{Key: "a", Value: BSONArray{1, "x", nil, true}}}}}),
		EncodeBSON(BSONDoc{{Key: "bin", Value: BSONBinary{Subtype: 0, Data: []byte("abc")}}, {Key: "re", Value: BSONRegex{Pattern: "a", Options: "i"}}}),
		{},
		{0x05, 0x00, 0x00, 0x00, 0x00},
		{0x04, 0x00, 0x00, 0x00},
		{0xff, 0xff, 0xff, 0x7f, 0x00},
		{0x08, 0x00, 0x00, 0x00, 0x08, 'a', 0x00, 0x02},
		{0x0c, 0x00, 0x00, 0x00, 0x02, 's', 0x00, 0xff, 0xff, 0xff, 0x7f, 0x00},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := DecodeBSON(data)
		if err != nil {
			return
		}
		// Re-encoding a decoded document must also decode cleanly without panicking.
		re := EncodeBSON(doc)
		if _, err := DecodeBSON(re); err != nil && !errors.Is(err, ErrBSONTooLarge) && !errors.Is(err, ErrBSONElemLimit) {
			t.Fatalf("re-encoded valid BSON failed to decode: %v", err)
		}
	})
}

// Ensure io import is used if needed in future expansions.
var _ = io.EOF
