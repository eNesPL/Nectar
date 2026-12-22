package integration_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/db/redis"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	httpproto "github.com/nectar-honeypot/nectar/internal/proto/http"
	sshproto "github.com/nectar-honeypot/nectar/internal/proto/ssh"
	"github.com/nectar-honeypot/nectar/internal/tarpit"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

func TestKillChainHTTPToSSHToRedis(t *testing.T) {
	dir := t.TempDir()

	cfg := config.Default()
	cfg.Persona = "ai-cloud-node"
	cfg.DataDir = dir

	ident, err := identity.LoadOrCreate(dir, cfg.Persona, false)
	if err != nil {
		t.Fatalf("identity.LoadOrCreate: %v", err)
	}

	seeder := core.NewSeeder([]byte("integration-test-secret-key-32b!"), nil)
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

	httpModIface := httpproto.New(deps, config.ModuleConfig{
		Enabled:      true,
		SEOWhitelist: true,
	})
	httpMod := httpModIface.(*httpproto.Module)
	httpMod.SetDripEnabled(false)

	sshModIface := sshproto.New(deps, config.ModuleConfig{
		Enabled:                  true,
		Bind:                     "127.0.0.1:0",
		AuthMode:                 config.AuthModeHoneyCredsPriority,
		FakeFailuresBeforeAccept: 0,
	})
	sshMod := sshModIface.(*sshproto.Module)

	redisModIface := redis.New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	})
	redisMod := redisModIface.(*redis.Module)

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
	startMod("ssh", sshMod)
	startMod("redis", redisMod)

	sshAddr := waitForAddr(t, "ssh", sshMod.Addr, 5*time.Second)
	redisAddr := waitForAddr(t, "redis", redisMod.Addr, 5*time.Second)

	// Step 1: Fetch /.env from HTTP handler and extract SSH/Redis honey-creds.
	req := httptest.NewRequest(http.MethodGet, "http://"+ident.Hostname+"."+ident.Domain+"/.env", nil)
	req.RemoteAddr = "198.51.100.42:54321"
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; autonomous-agent/1.0)")
	req.Header.Set("Accept", "text/plain,*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	rr := httptest.NewRecorder()
	httpMod.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("GET /.env returned status %d, want 200", rr.Code)
	}
	envVars := parseDotEnv(rr.Body.String())
	sshUser := envVars["SSH_DEPLOY_USER"]
	sshPass := envVars["SSH_DEPLOY_PASS"]
	if sshUser == "" || sshPass == "" {
		t.Fatalf("missing SSH_DEPLOY_USER or SSH_DEPLOY_PASS in /.env:\n%s", rr.Body.String())
	}
	t.Logf("extracted honey-cred from /.env: user=%s", sshUser)

	// Step 2: Connect via SSH using the harvested honey-cred and run "id; cat /opt/app/.env".
	sshCfg := &ssh.ClientConfig{
		User: sshUser,
		Auth: []ssh.AuthMethod{
			ssh.Password(sshPass),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	sshClient, err := ssh.Dial("tcp", sshAddr, sshCfg)
	if err != nil {
		t.Fatalf("ssh.Dial(%s) with honey-cred failed: %v", sshAddr, err)
	}
	sshSess, err := sshClient.NewSession()
	if err != nil {
		_ = sshClient.Close()
		t.Fatalf("sshClient.NewSession: %v", err)
	}
	out, err := sshSess.CombinedOutput("id; cat /opt/app/.env")
	if err != nil {
		_ = sshSess.Close()
		_ = sshClient.Close()
		t.Fatalf("ssh exec failed: %v (output: %s)", err, string(out))
	}
	_ = sshSess.Close()
	_ = sshClient.Close()
	if len(out) == 0 {
		t.Fatalf("expected non-empty SSH command output")
	}
	t.Logf("SSH command succeeded (%d bytes output)", len(out))

	// Step 3: Connect to Redis via raw RESP TCP, send AUTH <user> <pass> and KEYS *.
	conn, err := net.DialTimeout("tcp", redisAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("net.Dial(%s) redis: %v", redisAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	if err := writeRESPCommand(conn, "AUTH", sshUser, sshPass); err != nil {
		_ = conn.Close()
		t.Fatalf("send redis AUTH: %v", err)
	}
	authReply, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read redis AUTH reply: %v", err)
	}
	if !strings.HasPrefix(authReply, "+OK") {
		_ = conn.Close()
		t.Fatalf("redis AUTH reply = %q, want +OK", strings.TrimSpace(authReply))
	}

	if err := writeRESPCommand(conn, "KEYS", "*"); err != nil {
		_ = conn.Close()
		t.Fatalf("send redis KEYS *: %v", err)
	}
	keysCount, err := readRESPArrayCount(br)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read redis KEYS * reply: %v", err)
	}
	if keysCount <= 0 {
		_ = conn.Close()
		t.Fatalf("redis KEYS * returned %d keys, want > 0", keysCount)
	}
	_ = conn.Close()
	t.Logf("Redis AUTH + KEYS * succeeded (%d keys)", keysCount)

	// Step 4: Stop listeners and flush ring buffer into SQLite before asserting telemetry.
	cancelMods()
	wg.Wait()
	cancelRing()
	<-ringDone

	campaigns, err := store.ListCampaigns(20)
	if err != nil {
		t.Fatalf("store.ListCampaigns: %v", err)
	}
	if len(campaigns) == 0 {
		t.Fatalf("expected at least 1 campaign, got 0")
	}
	if len(campaigns) != 1 {
		t.Fatalf("expected exactly 1 unified campaign, got %d: %+v", len(campaigns), campaigns)
	}

	camp := campaigns[0]
	for _, wantProto := range []string{"http", "ssh", "redis"} {
		if !slices.Contains(camp.ProtocolsTouched, wantProto) {
			t.Errorf("campaign %s protocols_touched = %v, missing %q", camp.CampaignID, camp.ProtocolsTouched, wantProto)
		}
	}
	if camp.KillChainDepth < 3 {
		t.Errorf("campaign %s kill_chain_depth = %d, want >= 3", camp.CampaignID, camp.KillChainDepth)
	}

	sessions, err := store.ListSessions(20)
	if err != nil {
		t.Fatalf("store.ListSessions: %v", err)
	}
	foundSSHHoneyCred := false
	for _, s := range sessions {
		if s.Protocol == "ssh" && s.AuthType == "honey_cred" {
			foundSSHHoneyCred = true
			if s.CampaignID != camp.CampaignID {
				t.Errorf("SSH session campaign_id = %q, want %q", s.CampaignID, camp.CampaignID)
			}
			break
		}
	}
	if !foundSSHHoneyCred {
		t.Fatalf("expected SSH session with auth_type=\"honey_cred\", got sessions: %+v", sessions)
	}
}

func TestConfigExampleValid(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	var cfgPath string
	for {
		cand := filepath.Join(dir, "config.example.yaml")
		if _, statErr := os.Stat(cand); statErr == nil {
			cfgPath = cand
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("config.example.yaml not found")
		}
		dir = parent
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load(%s): %v", cfgPath, err)
	}
	if warnings := config.Warnings(cfg); len(warnings) > 0 {
		t.Errorf("config.example.yaml produced unexpected persona warnings: %v", warnings)
	}
}

func waitForAddr(t *testing.T, name string, addrFn func() string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if addr := addrFn(); addr != "" {
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s listener to bind", name)
	return ""
}

func parseDotEnv(body string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

func writeRESPCommand(w io.Writer, args ...string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func readRESPArrayCount(r *bufio.Reader) (int, error) {
	hdr, err := r.ReadString('\n')
	if err != nil {
		return 0, err
	}
	hdr = strings.TrimSpace(hdr)
	if !strings.HasPrefix(hdr, "*") {
		return 0, fmt.Errorf("expected RESP array header, got %q", hdr)
	}
	count, err := strconv.Atoi(hdr[1:])
	if err != nil {
		return 0, fmt.Errorf("invalid RESP array count %q: %w", hdr, err)
	}
	for i := 0; i < count; i++ {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return 0, err
		}
		lenLine = strings.TrimSpace(lenLine)
		if !strings.HasPrefix(lenLine, "$") {
			return 0, fmt.Errorf("expected RESP bulk header, got %q", lenLine)
		}
		n, err := strconv.Atoi(lenLine[1:])
		if err != nil {
			return 0, fmt.Errorf("invalid RESP bulk length %q: %w", lenLine, err)
		}
		if n >= 0 {
			buf := make([]byte, n+2) // payload + CRLF
			if _, err := io.ReadFull(r, buf); err != nil {
				return 0, err
			}
		}
	}
	return count, nil
}
