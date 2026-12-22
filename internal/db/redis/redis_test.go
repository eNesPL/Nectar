package redis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sort"
	"strconv"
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

type respValue struct {
	kind byte
	str  string
	num  int64
	arr  []respValue
	kv   map[string]respValue
	null bool
}

func encodeRESP(args ...string) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&buf, "$%d\r\n%s\r\n", len(a), a)
	}
	return buf.Bytes()
}

func readRESP(t *testing.T, r *bufio.Reader) respValue {
	t.Helper()
	v, err := decodeRESP(r)
	if err != nil {
		t.Fatalf("readRESP failed: %v", err)
	}
	return v
}

func decodeRESP(r *bufio.Reader) (respValue, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return respValue{}, err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return respValue{}, errors.New("empty RESP line")
	}
	prefix := line[0]
	payload := line[1:]
	switch prefix {
	case '+', '-':
		return respValue{kind: prefix, str: payload}, nil
	case ':':
		n, err := strconv.ParseInt(payload, 10, 64)
		return respValue{kind: ':', num: n}, err
	case '_':
		return respValue{kind: '_', null: true}, nil
	case '$':
		n, err := strconv.Atoi(payload)
		if err != nil {
			return respValue{}, err
		}
		if n < 0 {
			return respValue{kind: '$', null: true}, nil
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return respValue{}, err
		}
		return respValue{kind: '$', str: string(b[:n])}, nil
	case '*':
		n, err := strconv.Atoi(payload)
		if err != nil {
			return respValue{}, err
		}
		if n < 0 {
			return respValue{kind: '*', null: true}, nil
		}
		arr := make([]respValue, n)
		for i := 0; i < n; i++ {
			item, err := decodeRESP(r)
			if err != nil {
				return respValue{}, err
			}
			arr[i] = item
		}
		return respValue{kind: '*', arr: arr}, nil
	case '%':
		n, err := strconv.Atoi(payload)
		if err != nil {
			return respValue{}, err
		}
		kv := make(map[string]respValue, n)
		for i := 0; i < n; i++ {
			k, err := decodeRESP(r)
			if err != nil {
				return respValue{}, err
			}
			v, err := decodeRESP(r)
			if err != nil {
				return respValue{}, err
			}
			kv[k.str] = v
		}
		return respValue{kind: '%', kv: kv}, nil
	default:
		return respValue{}, fmt.Errorf("unexpected RESP prefix %q", prefix)
	}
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

func sendCmd(t *testing.T, conn net.Conn, r *bufio.Reader, args ...string) respValue {
	t.Helper()
	if _, err := conn.Write(encodeRESP(args...)); err != nil {
		t.Fatalf("write %v: %v", args, err)
	}
	return readRESP(t, r)
}

func TestCommandsRESP2RESP3AndInline(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 6379}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, server)
	}()

	r := bufio.NewReader(client)

	// Inline PING
	_, _ = client.Write([]byte("PING\r\n"))
	if v := readRESP(t, r); v.kind != '+' || v.str != "PONG" {
		t.Fatalf("inline PING got %+v, want +PONG", v)
	}

	// Inline quoted PING
	_, _ = client.Write([]byte("PING \"hello world\"\r\n"))
	if v := readRESP(t, r); v.kind != '$' || v.str != "hello world" {
		t.Fatalf("inline PING msg got %+v", v)
	}

	// HELLO 2
	v := sendCmd(t, client, r, "HELLO", "2")
	if v.kind != '*' || len(v.arr) != 14 {
		t.Fatalf("HELLO 2 got %+v, want array len 14", v)
	}

	// HELLO 3
	v = sendCmd(t, client, r, "HELLO", "3")
	if v.kind != '%' {
		t.Fatalf("HELLO 3 got kind %q, want '%%'", v.kind)
	}
	if v.kv["server"].str != "redis" || v.kv["version"].str != "7.2.4" || v.kv["proto"].num != 3 {
		t.Fatalf("HELLO 3 unexpected map: %+v", v.kv)
	}

	// HELLO unsupported version
	if v := sendCmd(t, client, r, "HELLO", "9"); v.kind != '-' || !strings.Contains(v.str, "NOPROTO") {
		t.Fatalf("HELLO 9 got %+v, want NOPROTO error", v)
	}

	// AUTH accept-all
	if v := sendCmd(t, client, r, "AUTH", "randompass123"); v.kind != '+' || v.str != "OK" {
		t.Fatalf("AUTH got %+v, want +OK", v)
	}

	// AUTH root + pass
	if v := sendCmd(t, client, r, "AUTH", "root", "toor"); v.kind != '+' || v.str != "OK" {
		t.Fatalf("AUTH root got %+v, want +OK", v)
	}

	// INFO & INFO server
	info := sendCmd(t, client, r, "INFO")
	if info.kind != '$' || !strings.Contains(info.str, "redis_version:7.2.4") || !strings.Contains(info.str, "db0:keys=") || !strings.Contains(info.str, "used_memory_human:") {
		t.Fatalf("INFO missing expected fields: %.200s", info.str)
	}
	infoSrv := sendCmd(t, client, r, "INFO", "server")
	if infoSrv.kind != '$' || !strings.Contains(infoSrv.str, "redis_version:7.2.4") || strings.Contains(infoSrv.str, "# Keyspace") {
		t.Fatalf("INFO server unexpected: %.200s", infoSrv.str)
	}

	// DBSIZE
	dbSize := sendCmd(t, client, r, "DBSIZE")
	if dbSize.kind != ':' || dbSize.num < 128 || dbSize.num > 512 {
		t.Fatalf("DBSIZE got %+v, want 128..512", dbSize)
	}

	// KEYS *
	keysResp := sendCmd(t, client, r, "KEYS", "*")
	if keysResp.kind != '*' || int64(len(keysResp.arr)) != dbSize.num {
		t.Fatalf("KEYS * got %d keys, want %d", len(keysResp.arr), dbSize.num)
	}
	allKeys := make([]string, len(keysResp.arr))
	for i, k := range keysResp.arr {
		allKeys[i] = k.str
	}

	// Check expected prefixes exist
	for _, pref := range []string{"session:prod:", "oauth:token:", "billing:cache:", "vault:sync:", "k8s:secret:", "llm:prompt:"} {
		found := false
		for _, k := range allKeys {
			if strings.HasPrefix(k, pref) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected keyspace prefix %q not found", pref)
		}
	}

	// Filtered KEYS
	k8sResp := sendCmd(t, client, r, "KEYS", "k8s:secret:*")
	if k8sResp.kind != '*' || len(k8sResp.arr) == 0 {
		t.Fatalf("KEYS k8s:secret:* returned empty")
	}
	secretKey := k8sResp.arr[0].str

	// SCAN full pagination
	var scanned []string
	cursor := "0"
	for i := 0; i < 100; i++ {
		sc := sendCmd(t, client, r, "SCAN", cursor, "COUNT", "25")
		if sc.kind != '*' || len(sc.arr) != 2 {
			t.Fatalf("SCAN invalid response: %+v", sc)
		}
		cursor = sc.arr[0].str
		for _, item := range sc.arr[1].arr {
			scanned = append(scanned, item.str)
		}
		if cursor == "0" {
			break
		}
	}
	if cursor != "0" {
		t.Fatalf("SCAN did not terminate")
	}
	sort.Strings(scanned)
	sort.Strings(allKeys)
	if len(scanned) != len(allKeys) {
		t.Fatalf("SCAN got %d keys, want %d", len(scanned), len(allKeys))
	}
	for i := range allKeys {
		if scanned[i] != allKeys[i] {
			t.Fatalf("SCAN mismatch at %d: %q != %q", i, scanned[i], allKeys[i])
		}
	}

	// GET determinism & size & valid JSON
	g1 := sendCmd(t, client, r, "GET", "billing:cache:plan:0001")
	g2 := sendCmd(t, client, r, "GET", "billing:cache:plan:0001")
	if g1.kind != '$' || g1.str != g2.str {
		t.Fatalf("GET is not deterministic")
	}
	if len(g1.str) < 1800 || len(g1.str) > 9500 {
		t.Fatalf("GET unexpected size %d bytes", len(g1.str))
	}
	if !json.Valid([]byte(g1.str)) {
		t.Fatalf("GET did not return valid JSON")
	}

	// GET sensitive key injects honey-cred
	secVal := sendCmd(t, client, r, "GET", secretKey)
	if secVal.kind != '$' || !strings.Contains(secVal.str, "svc_") {
		t.Fatalf("GET sensitive key did not inject honey-cred: %.300s", secVal.str)
	}

	// HGETALL in RESP3 returns map
	hv := sendCmd(t, client, r, "HGETALL", secretKey)
	if hv.kind != '%' || hv.kv["access_token"].str == "" || hv.kv["service_user"].str == "" {
		t.Fatalf("HGETALL unexpected: %+v", hv)
	}

	// TYPE
	if tv := sendCmd(t, client, r, "TYPE", secretKey); tv.kind != '+' || tv.str != "hash" {
		t.Fatalf("TYPE secretKey got %+v, want hash", tv)
	}
	if tv := sendCmd(t, client, r, "TYPE", "billing:cache:plan:0001"); tv.kind != '+' || tv.str != "string" {
		t.Fatalf("TYPE billing key got %+v, want string", tv)
	}

	// CONFIG GET / SET
	cfgGet := sendCmd(t, client, r, "CONFIG", "GET", "dir")
	if cfgGet.kind != '%' || cfgGet.kv["dir"].str != "/var/lib/redis" {
		t.Fatalf("CONFIG GET dir got %+v", cfgGet)
	}
	if cs := sendCmd(t, client, r, "CONFIG", "SET", "dir", "/root/.ssh"); cs.kind != '+' || cs.str != "OK" {
		t.Fatalf("CONFIG SET dir got %+v, want +OK", cs)
	}
	cfgGet2 := sendCmd(t, client, r, "CONFIG", "GET", "dir")
	if cfgGet2.kv["dir"].str != "/root/.ssh" {
		t.Fatalf("CONFIG GET dir after SET got %+v, want /root/.ssh", cfgGet2)
	}

	// Persistence / RCE commands
	if sv := sendCmd(t, client, r, "SAVE"); sv.kind != '+' || sv.str != "OK" {
		t.Fatalf("SAVE got %+v", sv)
	}
	if bg := sendCmd(t, client, r, "BGSAVE"); bg.kind != '+' || !strings.Contains(bg.str, "Background") {
		t.Fatalf("BGSAVE got %+v", bg)
	}
	if sl := sendCmd(t, client, r, "SLAVEOF", "198.51.100.10", "6379"); sl.kind != '+' || sl.str != "OK" {
		t.Fatalf("SLAVEOF got %+v", sl)
	}
	if ml := sendCmd(t, client, r, "MODULE", "LOAD", "/tmp/x.so"); ml.kind != '-' {
		t.Fatalf("MODULE LOAD got %+v, want error", ml)
	}
	if fl := sendCmd(t, client, r, "FLUSHALL"); fl.kind != '+' || fl.str != "OK" {
		t.Fatalf("FLUSHALL got %+v", fl)
	}

	// SELECT / CLIENT / COMMAND / Unknown
	if sel := sendCmd(t, client, r, "SELECT", "0"); sel.kind != '+' {
		t.Fatalf("SELECT 0 got %+v", sel)
	}
	if sel := sendCmd(t, client, r, "SELECT", "99"); sel.kind != '-' {
		t.Fatalf("SELECT 99 got %+v, want error", sel)
	}
	if cn := sendCmd(t, client, r, "CLIENT", "SETNAME", "pentest-agent"); cn.kind != '+' {
		t.Fatalf("CLIENT SETNAME got %+v", cn)
	}
	if gn := sendCmd(t, client, r, "CLIENT", "GETNAME"); gn.str != "pentest-agent" {
		t.Fatalf("CLIENT GETNAME got %+v", gn)
	}
	if cc := sendCmd(t, client, r, "COMMAND", "COUNT"); cc.kind != ':' || cc.num < 15 {
		t.Fatalf("COMMAND COUNT got %+v", cc)
	}
	if unk := sendCmd(t, client, r, "FOOBAR", "1"); unk.kind != '-' || !strings.Contains(unk.str, "unknown command") {
		t.Fatalf("unknown cmd got %+v", unk)
	}

	// QUIT closes connection
	if q := sendCmd(t, client, r, "QUIT"); q.kind != '+' || q.str != "OK" {
		t.Fatalf("QUIT got %+v", q)
	}
	<-done

	// Verify telemetry events include db_query with rce classification & auth events
	events := sink.snapshot()
	var sawRCE, sawConfigSet, sawAuthAcceptAll bool
	for _, ev := range events {
		if ev.Type == "db_query" && ev.Fields["cmd"] == "CONFIG" && ev.Fields["query_class"] == "rce" {
			sawRCE = true
			if q, _ := ev.Fields["query"].(string); strings.Contains(q, "/root/.ssh") {
				sawConfigSet = true
			}
		}
		if ev.Type == "auth" && ev.Fields["auth_type"] == "accept_any" {
			sawAuthAcceptAll = true
		}
	}
	if !sawRCE || !sawConfigSet {
		t.Fatalf("expected CONFIG SET rce event in telemetry")
	}
	if !sawAuthAcceptAll {
		t.Fatalf("expected accept_any auth event in telemetry")
	}
}

func TestHoneyCredCrossProtocolRedemption(t *testing.T) {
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
		t.Fatal("redis module did not bind listener")
	}

	// Issue honey-cred from HTTP
	httpCred := deps.Creds.Issue("http-ja4-fp-01", "iphash-http-1", "http")
	if httpCred.CampaignID == "" {
		t.Fatal("expected non-empty CampaignID")
	}

	// Case 1: AUTH <password> (password-only)
	conn1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	r1 := bufio.NewReader(conn1)
	if v := sendCmd(t, conn1, r1, "AUTH", httpCred.Password); v.kind != '+' || v.str != "OK" {
		t.Fatalf("AUTH pass got %+v", v)
	}
	_ = sendCmd(t, conn1, r1, "INFO")
	_ = sendCmd(t, conn1, r1, "QUIT")
	_ = conn1.Close()

	// Case 2: AUTH <user> <password>
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	r2 := bufio.NewReader(conn2)
	if v := sendCmd(t, conn2, r2, "AUTH", httpCred.Username, httpCred.Password); v.kind != '+' || v.str != "OK" {
		t.Fatalf("AUTH user pass got %+v", v)
	}
	_ = sendCmd(t, conn2, r2, "QUIT")
	_ = conn2.Close()

	// Case 3: HELLO 3 AUTH <user> <password>
	conn3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial 3: %v", err)
	}
	r3 := bufio.NewReader(conn3)
	if v := sendCmd(t, conn3, r3, "HELLO", "3", "AUTH", httpCred.Username, httpCred.Password); v.kind != '%' {
		t.Fatalf("HELLO 3 AUTH got %+v", v)
	}
	_ = sendCmd(t, conn3, r3, "QUIT")
	_ = conn3.Close()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not shut down after cancel")
	}

	events := sink.snapshot()
	redeemedCount := 0
	linkedInfo := false
	for _, ev := range events {
		if ev.Type == "cred_redeemed" &&
			ev.CampaignID == httpCred.CampaignID &&
			ev.Protocol == "redis" &&
			ev.Fields["source_proto"] == "http" &&
			ev.Fields["target_proto"] == "redis" {
			redeemedCount++
		}
		if ev.Type == "db_query" && ev.Fields["cmd"] == "INFO" && ev.CampaignID == httpCred.CampaignID {
			linkedInfo = true
		}
	}
	if redeemedCount != 3 {
		t.Fatalf("got %d cred_redeemed events, want 3", redeemedCount)
	}
	if !linkedInfo {
		t.Fatalf("expected subsequent db_query event to carry HTTP campaignID %s", httpCred.CampaignID)
	}

	// Verify campaign linked in SQLite store
	rep, err := store.Report(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	foundCamp := false
	for _, c := range rep.TopCampaigns {
		if c.CampaignID == httpCred.CampaignID {
			foundCamp = true
			hasRedis := false
			for _, p := range c.ProtocolsTouched {
				if p == "redis" {
					hasRedis = true
				}
			}
			if !hasRedis {
				t.Fatalf("campaign %s protocols %v missing redis", c.CampaignID, c.ProtocolsTouched)
			}
		}
	}
	if !foundCamp {
		t.Fatalf("campaign %s not found in store report", httpCred.CampaignID)
	}
}

func TestMaskPasswords(t *testing.T) {
	deps, sink, _ := newTestDeps(t, true)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 6379}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, server)
	}()

	r := bufio.NewReader(client)
	secret1 := "SuperSecretPass99!"
	secret2 := "AnotherSecret88!"
	_ = sendCmd(t, client, r, "AUTH", "alice", secret1)
	_ = sendCmd(t, client, r, "HELLO", "3", "AUTH", "bob", secret2)
	_ = sendCmd(t, client, r, "QUIT")
	<-done

	for _, ev := range sink.snapshot() {
		raw, _ := json.Marshal(ev.Fields)
		if strings.Contains(string(raw), secret1) || strings.Contains(string(raw), secret2) {
			t.Fatalf("raw password leaked in event %s: %s", ev.Type, string(raw))
		}
		if ev.Type == "auth" && ev.Fields["password_masked"] != true {
			t.Fatalf("expected password_masked=true in auth event: %+v", ev.Fields)
		}
	}
}

func TestParseCommandLimits(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{"valid_resp", "*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n", nil},
		{"valid_inline", "PING hello\r\n", nil},
		{"valid_inline_lf", "PING\n", nil},
		{"oversize_bulk", "*1\r\n$2097152\r\n", ErrBulkTooLong},
		{"oversize_array", "*2048\r\n", ErrArrayTooLong},
		{"negative_array", "*-1\r\n", ErrArrayTooLong},
		{"oversize_line", strings.Repeat("A", MaxLineLen+10) + "\r\n", ErrLineTooLong},
		{"unbalanced_quote", "PING \"hello\r\n", ErrProtocol},
		{"missing_crlf", "*1\r\n$3\r\nabcXX", ErrProtocol},
		{"unexpected_dollar", "$3\r\nfoo\r\n", ErrProtocol},
		{"cmd_too_large", "*5\r\n" + strings.Repeat("$1048576\r\n"+strings.Repeat("x", 1048576)+"\r\n", 5), ErrCommandTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCommand(bufio.NewReader(strings.NewReader(tc.input)))
			if tc.wantErr == nil && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"*", "session:prod:1", true},
		{"session:*", "session:prod:1", true},
		{"k8s:secret:*", "session:prod:1", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{`a\*c`, "a*c", true},
		{`a\*c`, "abc", false},
		{"*a*b*c*", "xxayybyyczz", true},
		{strings.Repeat("*a", 20) + "b", strings.Repeat("a", 50), false},
	}
	for _, tc := range cases {
		if got := matchGlob(tc.pat, tc.s); got != tc.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tc.pat, tc.s, got, tc.want)
		}
	}
}

func FuzzParseCommand(f *testing.F) {
	seeds := [][]byte{
		[]byte("PING\r\n"),
		[]byte("PING \"hello world\"\n"),
		[]byte("*1\r\n$4\r\nPING\r\n"),
		[]byte("*3\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n"),
		[]byte("*999999999\r\n"),
		[]byte("*1\r\n$999999999\r\n"),
		[]byte("*-5\r\n"),
		[]byte("*1\r\n$-1\r\n"),
		[]byte("$3\r\nfoo\r\n"),
		[]byte("\r\n\r\nPING\r\n"),
		[]byte("AUTH \"unterminated"),
		[]byte("*2\r\n+OK\r\n$3\r\nabc\r\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		args, err := ParseCommand(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return
		}
		if len(args) > MaxArrayLen {
			t.Fatalf("returned %d args > MaxArrayLen", len(args))
		}
		total := 0
		for _, a := range args {
			if len(a) > MaxBulkSize {
				t.Fatalf("returned arg len %d > MaxBulkSize", len(a))
			}
			total += len(a)
		}
		if total > MaxCommandBytes {
			t.Fatalf("returned total bytes %d > MaxCommandBytes", total)
		}
	})
}
