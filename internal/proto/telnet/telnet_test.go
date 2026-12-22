package telnet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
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
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/tarpit"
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

type testEnv struct {
	deps  *app.Deps
	sink  *captureSink
	store *telemetry.Store
	mod   *Module
	stop  func()
}

func newTestEnv(t *testing.T, mc config.ModuleConfig, cfgMut func(*config.Config)) *testEnv {
	t.Helper()
	dir := t.TempDir()

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Limits.MaxConnectionDuration.SSH = 30 * time.Second
	if cfgMut != nil {
		cfgMut(cfg)
	}

	id, err := identity.LoadOrCreate(dir, "iot-edge-gateway", false)
	if err != nil {
		t.Fatalf("identity.LoadOrCreate: %v", err)
	}

	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	gen, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}

	store, err := telemetry.OpenStore(filepath.Join(dir, "nectar.db"))
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}

	sink := &captureSink{}
	creds := honeycreds.New(seeder, sink, store)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       10,
		MaxConnPerSubnet24: 50,
		GlobalMaxConn:      100,
		MaxLongStreams:     20,
	})

	deps := &app.Deps{
		Cfg:      cfg,
		Identity: id,
		Seeder:   seeder,
		Gen:      gen,
		Sink:     sink,
		Store:    store,
		Creds:    creds,
		Limits:   lim,
		Tarpit:   tarpit.NewController(),
		Tracker:  classify.NewTracker(),
	}

	if mc.Bind == "" {
		mc.Bind = "127.0.0.1:0"
	}
	if mc.Port == 0 {
		mc.Port = defaultPort
	}

	mod := New(deps, mc).(*Module)
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for mod.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if mod.Addr() == "" {
		cancel()
		_ = store.Close()
		t.Fatal("telnet module failed to bind listener")
	}

	stop := func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("module Start returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("module Start did not stop in time")
		}
		_ = store.Close()
	}

	return &testEnv{
		deps:  deps,
		sink:  sink,
		store: store,
		mod:   mod,
		stop:  stop,
	}
}

func waitForSessions(t *testing.T, store *telemetry.Store, want int) []telemetry.ShellSession {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		sessions, err := store.ListSessions(10)
		if err != nil {
			t.Fatalf("ListSessions: %v", err)
		}
		if len(sessions) >= want {
			return sessions
		}
		time.Sleep(15 * time.Millisecond)
	}
	sessions, _ := store.ListSessions(10)
	t.Fatalf("timed out waiting for %d sessions, got %d", want, len(sessions))
	return nil
}

func readUntil(t *testing.T, br *bufio.Reader, suffix string) string {
	t.Helper()
	var buf bytes.Buffer
	for {
		b, err := br.ReadByte()
		if err != nil {
			t.Fatalf("readUntil(%q) failed after %q: %v", suffix, buf.String(), err)
		}
		buf.WriteByte(b)
		if strings.HasSuffix(buf.String(), suffix) {
			return buf.String()
		}
	}
}

func TestTelnetIACLoginRouterAndVFS(t *testing.T) {
	env := newTestEnv(t, config.ModuleConfig{Enabled: true}, nil)
	defer env.stop()

	conn, err := net.DialTimeout("tcp", env.mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(conn)
	host := env.deps.Identity.Hostname
	prompt := host + "# "

	// Wait for Username prompt.
	_ = readUntil(t, br, "Username: ")

	// Send Telnet IAC negotiation sequences (WILL, DO, SB..SE) interleaved with username "admin".
	iacPayload := []byte{
		iacByte, cmdWILL, 0x18, // WILL TERMINAL-TYPE
		iacByte, cmdDO, optSGA, // DO SUPPRESS-GO-AHEAD
		iacByte, cmdSB, 0x18, 0x00, 'x', 't', 'e', 'r', 'm', iacByte, cmdSE, // SB TERMINAL-TYPE ... SE
	}
	iacPayload = append(iacPayload, []byte("admin\r\n")...)
	if _, err := conn.Write(iacPayload); err != nil {
		t.Fatalf("write username with IAC: %v", err)
	}

	_ = readUntil(t, br, "Password: ")
	if _, err := io.WriteString(conn, "cisco123\r\n"); err != nil {
		t.Fatalf("write password: %v", err)
	}

	_ = readUntil(t, br, prompt)

	// 1. show running-config -> must be > 10 KB and include injected honey-cred.
	if _, err := io.WriteString(conn, "show running-config\r\n"); err != nil {
		t.Fatalf("write show running-config: %v", err)
	}
	runCfg := readUntil(t, br, prompt)
	if len(runCfg) <= 10*1024 {
		t.Fatalf("expected show running-config > 10 KB, got %d bytes", len(runCfg))
	}
	if !strings.Contains(runCfg, "username svc_") {
		t.Fatalf("expected injected honey-cred in show running-config, snippet=%q", runCfg[:min(512, len(runCfg))])
	}

	// 2. show ip bgp -> dense BGP table.
	if _, err := io.WriteString(conn, "show ip bgp\r\n"); err != nil {
		t.Fatalf("write show ip bgp: %v", err)
	}
	bgpOut := readUntil(t, br, prompt)
	if len(bgpOut) <= 10*1024 || !strings.Contains(bgpOut, "BGP table version") {
		t.Fatalf("unexpected show ip bgp output (len=%d)", len(bgpOut))
	}

	// 3. configure terminal -> (config)# -> end -> #.
	if _, err := io.WriteString(conn, "configure terminal\r\n"); err != nil {
		t.Fatalf("write configure terminal: %v", err)
	}
	_ = readUntil(t, br, host+"(config)# ")
	if _, err := io.WriteString(conn, "end\r\n"); err != nil {
		t.Fatalf("write end: %v", err)
	}
	_ = readUntil(t, br, prompt)

	// 4. VFS fallback: uname -a.
	if _, err := io.WriteString(conn, "uname -a\r\n"); err != nil {
		t.Fatalf("write uname -a: %v", err)
	}
	unameOut := readUntil(t, br, prompt)
	if !strings.Contains(unameOut, "Linux") {
		t.Fatalf("expected VFS uname -a output containing Linux, got %q", unameOut)
	}

	// 5. Exit cleanly.
	_, _ = io.WriteString(conn, "exit\r\n")
	_, _ = io.ReadAll(br)
	_ = conn.Close()

	// Verify ShellSession + asciicast v2 persistence.
	sessions := waitForSessions(t, env.store, 1)
	sess, ok, err := env.store.GetSession(sessions[0].SessionID)
	if err != nil || !ok {
		t.Fatalf("GetSession: ok=%v err=%v", ok, err)
	}
	if sess.Protocol != "telnet" || sess.Username != "admin" || sess.Password != "cisco123" || sess.AuthType != "root_any" {
		t.Fatalf("unexpected session metadata: %+v", sess)
	}
	if sess.SummaryText == "" {
		t.Fatal("expected non-empty SummaryText")
	}

	// Validate asciicast v2 format.
	lines := strings.Split(strings.TrimSpace(string(sess.Cast)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected asciicast header + events, got %d lines", len(lines))
	}
	var hdr map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		t.Fatalf("invalid cast header JSON: %v", err)
	}
	if v, _ := hdr["version"].(float64); v != 2 {
		t.Fatalf("expected asciicast version 2, got %v", hdr["version"])
	}
	for i, line := range lines[1:] {
		var ev []any
		if err := json.Unmarshal([]byte(line), &ev); err != nil || len(ev) != 3 {
			t.Fatalf("invalid cast event line %d: %q (err=%v)", i+1, line, err)
		}
	}
}

func TestTelnetHoneyCredRedemptionAndPasswordMasking(t *testing.T) {
	env := newTestEnv(t, config.ModuleConfig{Enabled: true}, func(cfg *config.Config) {
		cfg.Privacy.MaskPasswords = true
	})
	defer env.stop()

	// Issue a honey-cred via HTTP first.
	cred := env.deps.Creds.Issue("http-fp-telnet-test", "http_ip_hash_1", "http")

	conn, err := net.DialTimeout("tcp", env.mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(conn)
	host := env.deps.Identity.Hostname
	prompt := host + "# "

	_ = readUntil(t, br, "Username: ")
	_, _ = io.WriteString(conn, cred.Username+"\r\n")
	_ = readUntil(t, br, "Password: ")
	_, _ = io.WriteString(conn, cred.Password+"\r\n")
	_ = readUntil(t, br, prompt)

	_, _ = io.WriteString(conn, "show version\r\n")
	_ = readUntil(t, br, prompt)
	_, _ = io.WriteString(conn, "exit\r\n")
	_, _ = io.ReadAll(br)
	_ = conn.Close()

	sessions := waitForSessions(t, env.store, 1)
	sess := sessions[0]
	if sess.Protocol != "telnet" || sess.AuthType != "honey_cred" {
		t.Fatalf("expected telnet honey_cred session, got proto=%q auth_type=%q", sess.Protocol, sess.AuthType)
	}
	if sess.CampaignID != cred.CampaignID {
		t.Fatalf("expected campaign_id=%q, got %q", cred.CampaignID, sess.CampaignID)
	}
	if sess.HoneyCredID != cred.ID {
		t.Fatalf("expected honey_cred_id=%q, got %q", cred.ID, sess.HoneyCredID)
	}
	if strings.Contains(sess.Password, cred.Password) || !strings.HasPrefix(sess.Password, "sha256:") {
		t.Fatalf("expected masked password in ShellSession, got %q", sess.Password)
	}

	var sawRedeemed bool
	for _, ev := range env.sink.snapshot() {
		if ev.Type == "cred_redeemed" && ev.CampaignID == cred.CampaignID {
			if ev.Fields["source_proto"] == "http" && ev.Fields["target_proto"] == "telnet" {
				sawRedeemed = true
			}
		}
		if ev.Type == "auth" {
			if raw, exists := ev.Fields["password"]; exists && raw == cred.Password {
				t.Fatalf("plaintext password leaked in auth event: %+v", ev.Fields)
			}
		}
	}
	if !sawRedeemed {
		t.Fatalf("expected cred_redeemed event for campaign %s", cred.CampaignID)
	}

	camps, err := env.store.ListCampaigns(10)
	if err != nil {
		t.Fatalf("ListCampaigns: %v", err)
	}
	var linked bool
	for _, c := range camps {
		if c.CampaignID == cred.CampaignID && slices.Contains(c.ProtocolsTouched, "telnet") {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("expected campaign %s linked to telnet, got %+v", cred.CampaignID, camps)
	}
}
