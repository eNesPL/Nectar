package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/nectar-honeypot/nectar/internal/db/elasticsearch"
	"github.com/nectar-honeypot/nectar/internal/db/mongodb"
	"github.com/nectar-honeypot/nectar/internal/db/mssql"
	"github.com/nectar-honeypot/nectar/internal/db/mysql"
	"github.com/nectar-honeypot/nectar/internal/db/postgres"
	"github.com/nectar-honeypot/nectar/internal/db/redis"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/proto/adb"
	dnsproto "github.com/nectar-honeypot/nectar/internal/proto/dns"
	"github.com/nectar-honeypot/nectar/internal/proto/docker"
	"github.com/nectar-honeypot/nectar/internal/proto/ftp"
	"github.com/nectar-honeypot/nectar/internal/proto/heralding"
	"github.com/nectar-honeypot/nectar/internal/proto/honeytrap"
	httpproto "github.com/nectar-honeypot/nectar/internal/proto/http"
	"github.com/nectar-honeypot/nectar/internal/proto/ics"
	"github.com/nectar-honeypot/nectar/internal/proto/k8s"
	"github.com/nectar-honeypot/nectar/internal/proto/mcp"
	"github.com/nectar-honeypot/nectar/internal/proto/ollama"
	"github.com/nectar-honeypot/nectar/internal/proto/openai"
	"github.com/nectar-honeypot/nectar/internal/proto/smtp"
	sshproto "github.com/nectar-honeypot/nectar/internal/proto/ssh"
	"github.com/nectar-honeypot/nectar/internal/proto/telnet"
	"github.com/nectar-honeypot/nectar/internal/proto/vault"
	"github.com/nectar-honeypot/nectar/internal/tarpit"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/ui"
)

func TestMultiProtocolHoneyCredChainExtended(t *testing.T) {
	dir := t.TempDir()

	cfg := config.Default()
	cfg.Persona = "ai-cloud-node"
	cfg.DataDir = dir

	ident, err := identity.LoadOrCreate(dir, cfg.Persona, false)
	if err != nil {
		t.Fatalf("identity.LoadOrCreate: %v", err)
	}

	seeder := core.NewSeeder([]byte("extended-integration-secret-32b!"), nil)
	engine, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}

	store, err := telemetry.OpenStore(filepath.Join(dir, "nectar.db"))
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}
	defer store.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	ring := telemetry.NewRing(1024, func(batch []telemetry.Event) {
		if werr := store.WriteBatch(batch); werr != nil {
			t.Errorf("store.WriteBatch: %v", werr)
		}
	})
	ringCtx, cancelRing := context.WithCancel(context.Background())
	ringDone := make(chan struct{})
	go func() {
		defer close(ringDone)
		ring.Run(ringCtx)
	}()

	creds := honeycreds.New(seeder, ring, store)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       50,
		MaxConnPerSubnet24: 100,
		GlobalMaxConn:      500,
		MaxLongStreams:     100,
	})

	deps := &app.Deps{
		Cfg:      cfg,
		Identity: ident,
		Seeder:   seeder,
		Gen:      engine,
		Sink:     ring,
		Store:    store,
		Creds:    creds,
		Limits:   lim,
		Tarpit:   tarpit.NewController(),
		Tracker:  classify.NewTracker(),
		Log:      log,
	}

	httpMod := httpproto.New(deps, config.ModuleConfig{
		Enabled:      true,
		SEOWhitelist: true,
	}).(*httpproto.Module)
	httpMod.SetDripEnabled(false)

	pgMod := postgres.New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	}).(*postgres.Module)

	ftpMod := ftp.New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	}).(*ftp.Module)

	telnetMod := telnet.New(deps, config.ModuleConfig{
		Enabled:                  true,
		Bind:                     "127.0.0.1:0",
		FakeFailuresBeforeAccept: 0,
	}).(*telnet.Module)

	modCtx, cancelMods := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	startMod := func(name string, m app.Module) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if merr := m.Start(modCtx); merr != nil && modCtx.Err() == nil {
				t.Errorf("%s module error: %v", name, merr)
			}
		}()
	}
	startMod("postgres", pgMod)
	startMod("ftp", ftpMod)
	startMod("telnet", telnetMod)

	pgAddr := waitForAddr(t, "postgres", pgMod.Addr, 5*time.Second)
	ftpAddr := waitForAddr(t, "ftp", ftpMod.Addr, 5*time.Second)
	telnetAddr := waitForAddr(t, "telnet", telnetMod.Addr, 5*time.Second)

	// Step 1: Issue honey-cred via HTTP GET /.env.
	req := httptest.NewRequest(http.MethodGet, "http://"+ident.Hostname+"."+ident.Domain+"/.env", nil)
	req.RemoteAddr = "198.51.100.77:51234"
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; autonomous-agent/2.0)")
	req.Header.Set("Accept", "text/plain,*/*")

	rr := httptest.NewRecorder()
	httpMod.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /.env status = %d, want 200", rr.Code)
	}
	envVars := parseDotEnv(rr.Body.String())
	user := envVars["SSH_DEPLOY_USER"]
	pass := envVars["SSH_DEPLOY_PASS"]
	if user == "" || pass == "" {
		t.Fatalf("missing honey-cred in /.env:\n%s", rr.Body.String())
	}

	// Step 2: Redeem honey-cred via PostgreSQL Wire v3 (StartupMessage + PasswordMessage).
	redeemPostgres(t, pgAddr, user, pass)

	// Step 3: Redeem honey-cred via FTP (USER / PASS).
	redeemFTP(t, ftpAddr, user, pass)

	// Step 4: Redeem honey-cred via Telnet (Username: / Password:).
	redeemTelnet(t, telnetAddr, ident.Hostname, user, pass)

	// Step 5: Stop listeners and flush ring buffer into SQLite before asserting telemetry.
	cancelMods()
	wg.Wait()
	cancelRing()
	<-ringDone

	campaigns, err := store.ListCampaigns(20)
	if err != nil {
		t.Fatalf("store.ListCampaigns: %v", err)
	}
	if len(campaigns) != 1 {
		t.Fatalf("expected exactly 1 unified campaign, got %d: %+v", len(campaigns), campaigns)
	}

	camp := campaigns[0]
	for _, wantProto := range []string{"http", "postgres", "ftp", "telnet"} {
		if !slices.Contains(camp.ProtocolsTouched, wantProto) {
			t.Errorf("campaign %s protocols_touched = %v, missing %q", camp.CampaignID, camp.ProtocolsTouched, wantProto)
		}
	}
	if camp.KillChainDepth < 4 {
		t.Errorf("campaign %s kill_chain_depth = %d, want >= 4", camp.CampaignID, camp.KillChainDepth)
	}
}

func TestAllModulesConstructible(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir

	ident, err := identity.LoadOrCreate(dir, cfg.Persona, false)
	if err != nil {
		t.Fatalf("identity.LoadOrCreate: %v", err)
	}
	seeder := core.NewSeeder([]byte("all-modules-construct-secret-32b"), nil)
	engine, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}
	store, err := telemetry.OpenStore(filepath.Join(dir, "nectar.db"))
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}
	defer store.Close()

	ring := telemetry.NewRing(128, func([]telemetry.Event) {})
	deps := &app.Deps{
		Cfg:      cfg,
		Identity: ident,
		Seeder:   seeder,
		Gen:      engine,
		Sink:     ring,
		Store:    store,
		Creds:    honeycreds.New(seeder, ring, store),
		Limits: limits.New(limits.Config{
			MaxConnPerIP:       10,
			MaxConnPerSubnet24: 50,
			GlobalMaxConn:      200,
			MaxLongStreams:     50,
		}),
		Tarpit:  tarpit.NewController(),
		Tracker: classify.NewTracker(),
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	cases := []struct {
		wantName string
		mod      app.Module
	}{
		{"http", httpproto.New(deps, config.ModuleConfig{Enabled: true, Ports: []int{8080}})},
		{"mcp", mcp.New(deps, config.ModuleConfig{Enabled: true, Port: 8081})},
		{"ollama", ollama.New(deps, config.ModuleConfig{Enabled: true, Port: 11434})},
		{"openai", openai.New(deps, config.ModuleConfig{Enabled: true, Port: 8000})},
		{"ssh", sshproto.New(deps, config.ModuleConfig{Enabled: true, Port: 2222})},
		{"redis", redis.New(deps, config.ModuleConfig{Enabled: true, Port: 6379})},
		{"ui", ui.New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:9090"})},
		{"postgres", postgres.New(deps, config.ModuleConfig{Enabled: true, Port: 5432})},
		{"mysql", mysql.New(deps, config.ModuleConfig{Enabled: true, Port: 3306})},
		{"mongodb", mongodb.New(deps, config.ModuleConfig{Enabled: true, Port: 27017})},
		{"elasticsearch", elasticsearch.New(deps, config.ModuleConfig{Enabled: true, Port: 9200})},
		{"mssql", mssql.New(deps, config.ModuleConfig{Enabled: true, Port: 1433})},
		{"k8s", k8s.New(deps, config.ModuleConfig{Enabled: true, Port: 6443})},
		{"vault", vault.New(deps, config.ModuleConfig{Enabled: true, Port: 8200})},
		{"docker", docker.New(deps, config.ModuleConfig{Enabled: true, Port: 2375})},
		{"telnet", telnet.New(deps, config.ModuleConfig{Enabled: true, Port: 2323})},
		{"adb", adb.New(deps, config.ModuleConfig{Enabled: true, Port: 5555})},
		{"ftp", ftp.New(deps, config.ModuleConfig{Enabled: true, Port: 2121})},
		{"smtp", smtp.New(deps, config.ModuleConfig{Enabled: true, Port: 2525})},
		{"dns", dnsproto.New(deps, config.ModuleConfig{Enabled: true, Port: 5353})},
		{"ics", ics.New(deps, config.ModuleConfig{Enabled: true, Ports: []int{5020, 1610}})},
		{"heralding", heralding.New(deps, config.ModuleConfig{Enabled: true, Ports: []int{110, 143, 1080, 5900}})},
		{"tcp_sink", honeytrap.New(deps, config.ModuleConfig{Enabled: true, Ports: []int{9999}})},
	}

	if len(cases) != 23 {
		t.Fatalf("expected 23 modules in test table, got %d", len(cases))
	}

	seen := make(map[string]struct{}, len(cases))
	for _, tc := range cases {
		if tc.mod == nil {
			t.Fatalf("module %q constructed as nil", tc.wantName)
		}
		got := tc.mod.Name()
		if got != tc.wantName {
			t.Errorf("module Name() = %q, want %q", got, tc.wantName)
		}
		if _, dup := seen[got]; dup {
			t.Errorf("duplicate module Name() %q", got)
		}
		seen[got] = struct{}{}
	}
}

func redeemPostgres(t *testing.T, addr, user, pass string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial postgres %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	// Encode Wire v3 StartupMessage.
	var body bytes.Buffer
	for _, kv := range [][2]string{{"user", user}, {"database", "production"}} {
		body.WriteString(kv[0])
		body.WriteByte(0)
		body.WriteString(kv[1])
		body.WriteByte(0)
	}
	body.WriteByte(0)
	startup := make([]byte, 8+body.Len())
	binary.BigEndian.PutUint32(startup[0:4], uint32(len(startup)))
	binary.BigEndian.PutUint32(startup[4:8], 196608) // Protocol v3.0
	copy(startup[8:], body.Bytes())

	if _, err := conn.Write(startup); err != nil {
		t.Fatalf("write pg startup: %v", err)
	}

	// Expect AuthenticationCleartextPassword ('R', authType=3).
	msgType, payload := readPGBackendMsg(t, br)
	if msgType != 'R' || len(payload) != 4 || binary.BigEndian.Uint32(payload) != 3 {
		t.Fatalf("postgres expected AuthenticationCleartextPassword, got %q (%x)", msgType, payload)
	}

	// Send PasswordMessage ('p').
	pwPayload := append([]byte(pass), 0)
	pwMsg := make([]byte, 5+len(pwPayload))
	pwMsg[0] = 'p'
	binary.BigEndian.PutUint32(pwMsg[1:5], uint32(4+len(pwPayload)))
	copy(pwMsg[5:], pwPayload)
	if _, err := conn.Write(pwMsg); err != nil {
		t.Fatalf("write pg password: %v", err)
	}

	// Read until ReadyForQuery ('Z'), confirming AuthenticationOk ('R', 0).
	sawAuthOK := false
	for {
		mt, pl := readPGBackendMsg(t, br)
		switch mt {
		case 'R':
			if len(pl) == 4 && binary.BigEndian.Uint32(pl) == 0 {
				sawAuthOK = true
			}
		case 'Z':
			if !sawAuthOK {
				t.Fatalf("postgres ReadyForQuery arrived before AuthenticationOk")
			}
			// Send Terminate ('X') cleanly.
			_, _ = conn.Write([]byte{'X', 0, 0, 0, 4})
			return
		}
	}
}

func readPGBackendMsg(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read pg message header: %v", err)
	}
	msgLen := int(binary.BigEndian.Uint32(hdr[1:5]))
	if msgLen < 4 {
		t.Fatalf("invalid pg message length %d", msgLen)
	}
	payload := make([]byte, msgLen-4)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read pg message payload: %v", err)
	}
	return hdr[0], payload
}

func redeemFTP(t *testing.T, addr, user, pass string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial ftp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	banner, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "220 ") {
		t.Fatalf("ftp banner = %q, err = %v", banner, err)
	}
	if _, err := io.WriteString(conn, "USER "+user+"\r\n"); err != nil {
		t.Fatalf("ftp write USER: %v", err)
	}
	resp, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(resp, "331 ") {
		t.Fatalf("ftp USER resp = %q, err = %v", resp, err)
	}
	if _, err := io.WriteString(conn, "PASS "+pass+"\r\n"); err != nil {
		t.Fatalf("ftp write PASS: %v", err)
	}
	resp, err = br.ReadString('\n')
	if err != nil || !strings.HasPrefix(resp, "230 ") {
		t.Fatalf("ftp PASS resp = %q, err = %v", resp, err)
	}
	_, _ = io.WriteString(conn, "QUIT\r\n")
	_, _ = br.ReadString('\n')
}

func redeemTelnet(t *testing.T, addr, hostname, user, pass string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial telnet %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	readUntilSuffix(t, br, "Username: ")
	if _, err := io.WriteString(conn, user+"\r\n"); err != nil {
		t.Fatalf("telnet write username: %v", err)
	}
	readUntilSuffix(t, br, "Password: ")
	if _, err := io.WriteString(conn, pass+"\r\n"); err != nil {
		t.Fatalf("telnet write password: %v", err)
	}
	readUntilSuffix(t, br, hostname+"# ")
	_, _ = io.WriteString(conn, "exit\r\n")
}

func readUntilSuffix(t *testing.T, br *bufio.Reader, suffix string) string {
	t.Helper()
	var buf bytes.Buffer
	for {
		b, err := br.ReadByte()
		if err != nil {
			t.Fatalf("readUntilSuffix(%q) failed after %q: %v", suffix, buf.String(), err)
		}
		buf.WriteByte(b)
		if strings.HasSuffix(buf.String(), suffix) {
			return buf.String()
		}
	}
}
