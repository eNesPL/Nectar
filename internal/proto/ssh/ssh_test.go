package sshproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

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
	ctx   context.Context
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

	id, err := identity.LoadOrCreate(dir, "ai-cloud-node", false)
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
		mc.Port = 2222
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
		t.Fatal("ssh module failed to bind listener")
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
		ctx:   ctx,
		stop:  stop,
	}
}

func waitForSessionCount(t *testing.T, store *telemetry.Store, want int) []telemetry.ShellSession {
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

func TestSSHAcceptRootAndFakeFailures(t *testing.T) {
	env := newTestEnv(t, config.ModuleConfig{
		Enabled:                  true,
		AuthMode:                 config.AuthModeAcceptRootAny,
		FakeFailuresBeforeAccept: 1,
	}, nil)
	defer env.stop()

	var attempt int
	clientCfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{
			ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) {
				attempt++
				if attempt == 1 {
					return "first-wrong-pw", nil
				}
				return "toor123", nil
			}), 3),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}

	client, err := ssh.Dial("tcp", env.mod.Addr(), clientCfg)
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}

	if attempt != 2 {
		t.Fatalf("expected 2 password attempts (1 fake_fail + 1 accept), got %d", attempt)
	}

	// 1. Test exec channel.
	execSess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession(exec): %v", err)
	}
	out, err := execSess.CombinedOutput("uname -a; id")
	if err != nil {
		t.Fatalf("CombinedOutput: %v (out=%q)", err, string(out))
	}
	_ = execSess.Close()
	outStr := string(out)
	if !strings.Contains(outStr, "Linux") || !strings.Contains(outStr, "uid=0(root)") {
		t.Fatalf("unexpected exec output: %q", outStr)
	}

	// 2. Test interactive shell channel with PTY.
	shellSess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession(shell): %v", err)
	}
	if err := shellSess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	stdin, err := shellSess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var shellOut bytes.Buffer
	shellSess.Stdout = &shellOut
	if err := shellSess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}

	// Send commands including a credential hunt on /opt/app/.env.
	_, _ = io.WriteString(stdin, "ls\r")
	time.Sleep(50 * time.Millisecond)
	_, _ = io.WriteString(stdin, "cat /opt/app/.env\r")
	time.Sleep(50 * time.Millisecond)
	_, _ = io.WriteString(stdin, "exit\r")
	if err := shellSess.Wait(); err != nil {
		t.Fatalf("shellSess.Wait: %v", err)
	}
	_ = shellSess.Close()
	_ = client.Close()

	shellStr := shellOut.String()
	if !strings.Contains(shellStr, "root@") {
		t.Fatalf("expected shell prompt in output, got %q", shellStr)
	}
	if !strings.Contains(shellStr, "DB_") && !strings.Contains(shellStr, "PASSWORD") && !strings.Contains(shellStr, "SECRET") {
		t.Fatalf("expected .env secrets in shell output, got %q", shellStr)
	}

	sessions := waitForSessionCount(t, env.store, 1)
	sess, ok, err := env.store.GetSession(sessions[0].SessionID)
	if err != nil || !ok {
		t.Fatalf("GetSession(%s): ok=%v err=%v", sessions[0].SessionID, ok, err)
	}
	if sess.Protocol != "ssh" || sess.Username != "root" || sess.Password != "toor123" || sess.AuthType != "root_any" {
		t.Fatalf("unexpected session metadata: %+v", sess)
	}
	if sess.SummaryText == "" {
		t.Fatal("expected non-empty SummaryText")
	}
	if !strings.Contains(string(sess.IntentsJSON), "recon") || !strings.Contains(string(sess.IntentsJSON), "cred_hunt") {
		t.Fatalf("expected recon and cred_hunt intents, got %s", string(sess.IntentsJSON))
	}

	// Validate asciicast v2 format.
	lines := strings.Split(strings.TrimSpace(string(sess.Cast)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected asciicast header + events, got %d lines: %q", len(lines), string(sess.Cast))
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

	// Verify fake_fail and accepted auth events were emitted.
	events := env.sink.snapshot()
	var sawFakeFail, sawAccepted, sawSessionEnd bool
	for _, ev := range events {
		if ev.Type == "auth" {
			switch ev.Fields["result"] {
			case "fake_fail":
				sawFakeFail = true
			case "accepted":
				sawAccepted = true
			}
		}
		if ev.Type == "session_end" {
			sawSessionEnd = true
		}
	}
	if !sawFakeFail || !sawAccepted || !sawSessionEnd {
		t.Fatalf("expected fake_fail=%v accepted=%v session_end=%v", sawFakeFail, sawAccepted, sawSessionEnd)
	}
}

func TestSSHHoneyCredPriorityAndRedemption(t *testing.T) {
	env := newTestEnv(t, config.ModuleConfig{
		Enabled:                  true,
		AuthMode:                 config.AuthModeHoneyCredsPriority,
		FakeFailuresBeforeAccept: 2,
	}, nil)
	defer env.stop()

	// Issue a honey-cred via HTTP first.
	cred := env.deps.Creds.Issue("http-ja4-fp-001", "http_ip_hash_1", "http")
	if cred.Username == "" || cred.Password == "" || cred.CampaignID == "" {
		t.Fatalf("invalid issued honey cred: %+v", cred)
	}

	// Use single-attempt ssh.Password (NOT retryable): honey-cred must bypass fake_failures_before_accept=2.
	clientCfg := &ssh.ClientConfig{
		User: cred.Username,
		Auth: []ssh.AuthMethod{
			ssh.Password(cred.Password),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}

	client, err := ssh.Dial("tcp", env.mod.Addr(), clientCfg)
	if err != nil {
		t.Fatalf("honey-cred login failed (should bypass fake_failures): %v", err)
	}

	execSess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	out, err := execSess.CombinedOutput("id; cat /opt/app/.env")
	if err != nil {
		t.Fatalf("CombinedOutput: %v", err)
	}
	_ = execSess.Close()
	_ = client.Close()

	if !strings.Contains(string(out), cred.Username) {
		t.Fatalf("expected username in id output, got %q", string(out))
	}

	sessions := waitForSessionCount(t, env.store, 1)
	sess := sessions[0]
	if sess.AuthType != "honey_cred" {
		t.Fatalf("expected auth_type=honey_cred, got %q", sess.AuthType)
	}
	if sess.HoneyCredID != cred.ID {
		t.Fatalf("expected honey_cred_id=%q, got %q", cred.ID, sess.HoneyCredID)
	}
	if sess.CampaignID != cred.CampaignID {
		t.Fatalf("expected campaign_id=%q, got %q", cred.CampaignID, sess.CampaignID)
	}

	// Check cred_redeemed and ssh cred_issued telemetry events stay on the original campaign.
	events := env.sink.snapshot()
	var sawRedeemed, sawSSHCredIssued bool
	for _, ev := range events {
		if ev.Type == "cred_redeemed" && ev.CampaignID == cred.CampaignID {
			if ev.Fields["source_proto"] == "http" && ev.Fields["target_proto"] == "ssh" {
				sawRedeemed = true
			}
		}
		if ev.Type == "cred_issued" && ev.Protocol == "ssh" {
			if ev.CampaignID != cred.CampaignID {
				t.Fatalf("expected ssh cred_issued on campaign %s, got %s", cred.CampaignID, ev.CampaignID)
			}
			sawSSHCredIssued = true
		}
	}
	if !sawRedeemed {
		t.Fatalf("expected cred_redeemed event for campaign %s", cred.CampaignID)
	}
	if !sawSSHCredIssued {
		t.Fatalf("expected ssh cred_issued event for campaign %s when reading /opt/app/.env", cred.CampaignID)
	}

	// Check campaign linkage in Store.
	camps, err := env.store.ListCampaigns(10)
	if err != nil {
		t.Fatalf("ListCampaigns: %v", err)
	}
	var linked bool
	for _, c := range camps {
		if c.CampaignID == cred.CampaignID && slices.Contains(c.ProtocolsTouched, "ssh") {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("expected campaign %s linked to ssh in store, got %+v", cred.CampaignID, camps)
	}
}

func TestSSHMassScannerEndlessh(t *testing.T) {
	env := newTestEnv(t, config.ModuleConfig{
		Enabled:  true,
		AuthMode: config.AuthModeAcceptRootAny,
	}, nil)
	defer env.stop()

	ipHash := env.deps.Seeder.IPHash("127.0.0.1", time.Now().UTC())
	base := time.Now().UTC()
	for i := 0; i < 12; i++ {
		env.deps.Tracker.Observe(ipHash, base.Add(time.Duration(i)*20*time.Millisecond))
	}
	if !env.deps.Tracker.IsMassScanner(ipHash) {
		t.Fatal("expected tracker to classify 127.0.0.1 as mass scanner")
	}

	conn, err := net.DialTimeout("tcp", env.mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))

	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("ReadString: %v", err)
	}
	if strings.HasPrefix(line, "SSH-") {
		t.Fatalf("expected Endlessh tarpit banner (not SSH-), got %q", line)
	}
	if !strings.HasSuffix(line, "\r\n") {
		t.Fatalf("expected CRLF-terminated Endlessh line, got %q", line)
	}

	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range env.sink.snapshot() {
			if ev.Fields["mode"] == "endlessh" {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected telemetry event with fields.mode=endlessh")
}

func TestSSHServerVersionAndMaskPasswords(t *testing.T) {
	secretPW := "SuperSecretHunterPw!99"
	env := newTestEnv(t, config.ModuleConfig{
		Enabled:                  true,
		AuthMode:                 config.AuthModeAcceptRootAny,
		FakeFailuresBeforeAccept: 0,
	}, func(cfg *config.Config) {
		cfg.Privacy.MaskPasswords = true
	})
	defer env.stop()

	// 1. Check raw banner matches Identity.SSHServerVersion.
	rawConn, err := net.DialTimeout("tcp", env.mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	bannerLine, err := bufio.NewReader(rawConn).ReadString('\n')
	_ = rawConn.Close()
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	gotBanner := strings.TrimRight(bannerLine, "\r\n")
	wantBanner := env.deps.Identity.SSHServerVersion
	if gotBanner != wantBanner {
		t.Fatalf("banner mismatch: got %q, want %q", gotBanner, wantBanner)
	}

	// 2. Test pubkey rejection (logs fingerprint, falls back to password) + masked password storage.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	wantFP := ssh.FingerprintSHA256(signer.PublicKey())

	clientCfg := &ssh.ClientConfig{
		User: "admin",
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(signer),
			ssh.Password(secretPW),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", env.mod.Addr(), clientCfg)
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	_ = client.Close()

	sessions := waitForSessionCount(t, env.store, 1)
	sess := sessions[0]
	if strings.Contains(sess.Password, secretPW) {
		t.Fatalf("plaintext password leaked in ShellSession.Password: %q", sess.Password)
	}
	if !strings.HasPrefix(sess.Password, "sha256:") {
		t.Fatalf("expected masked sha256 password in ShellSession.Password, got %q", sess.Password)
	}
	if strings.Contains(sess.SummaryText, secretPW) {
		t.Fatalf("plaintext password leaked in SummaryText: %q", sess.SummaryText)
	}

	var sawPubkey, sawMaskedAuth bool
	for _, ev := range env.sink.snapshot() {
		if ev.Type != "auth" {
			continue
		}
		if ev.Fields["auth_type"] == "pubkey" && ev.Fields["key_fingerprint"] == wantFP && ev.Fields["result"] == "fake_fail" {
			sawPubkey = true
		}
		if ev.Fields["result"] == "accepted" {
			if raw, exists := ev.Fields["password"]; exists && raw == secretPW {
				t.Fatalf("plaintext password leaked in auth event Fields: %+v", ev.Fields)
			}
			if masked, _ := ev.Fields["password_masked"].(bool); masked && ev.Fields["password_len"] == len(secretPW) {
				sawMaskedAuth = true
			}
		}
	}
	if !sawPubkey {
		t.Fatal("expected pubkey auth event with SHA256 fingerprint")
	}
	if !sawMaskedAuth {
		t.Fatal("expected masked password metadata in accepted auth event")
	}
}
