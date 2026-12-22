package smtp

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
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
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type memSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *memSink) Emit(e telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *memSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func newTestDeps(t *testing.T, maskPasswords bool) (*app.Deps, *memSink) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Privacy.MaskPasswords = maskPasswords

	seeder := core.NewSeeder([]byte("fedcba9876543210fedcba9876543210"), nil)
	sink := &memSink{}
	creds := honeycreds.New(seeder, sink, nil)
	id := &identity.Identity{
		Persona:  "web-app-stack",
		Hostname: "mx01",
		Domain:   "corp.example.test",
	}
	return &app.Deps{
		Cfg:      cfg,
		Identity: id,
		Seeder:   seeder,
		Sink:     sink,
		Creds:    creds,
		Tracker:  classify.NewTracker(),
	}, sink
}

func startTestModule(t *testing.T, deps *app.Deps, greetingDelay time.Duration) *Module {
	t.Helper()
	mod := New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	}).(*Module)
	mod.SetGreetingDelay(greetingDelay)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for mod.Addr() == "" {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("smtp module did not bind listener in time")
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("smtp Start returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("smtp Start did not stop in time")
		}
	})
	return mod
}

func readSMTPLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read smtp line: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

func sendSMTP(t *testing.T, conn net.Conn, br *bufio.Reader, cmd string) string {
	t.Helper()
	if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
		t.Fatalf("write %q: %v", cmd, err)
	}
	return readSMTPLine(t, br)
}

func TestSMTPFullSessionHoneyCredAndData(t *testing.T) {
	deps, sink := newTestDeps(t, false)
	mod := startTestModule(t, deps, 0)

	cred := deps.Creds.Issue("http-seed-smtp", "iphash_orig", "http")

	conn, err := net.DialTimeout("tcp", mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial smtp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)

	// 1. Banner
	banner := readSMTPLine(t, br)
	if banner != "220 mx01.corp.example.test ESMTP Postfix (Ubuntu)" {
		t.Fatalf("unexpected banner: %q", banner)
	}

	// 2. EHLO
	if _, err := io.WriteString(conn, "EHLO scanner.local\r\n"); err != nil {
		t.Fatalf("write EHLO: %v", err)
	}
	var ehloLines []string
	for {
		l := readSMTPLine(t, br)
		ehloLines = append(ehloLines, l)
		if strings.HasPrefix(l, "250 ") {
			break
		}
	}
	ehloJoined := strings.Join(ehloLines, "\n")
	for _, want := range []string{"250-AUTH PLAIN LOGIN", "250-SIZE 10485760", "250-VRFY", "250 OK"} {
		if !strings.Contains(ehloJoined, want) {
			t.Errorf("EHLO missing %q in:\n%s", want, ehloJoined)
		}
	}

	// 3. AUTH PLAIN with honey-cred
	plainToken := base64.StdEncoding.EncodeToString([]byte("\x00" + cred.Username + "\x00" + cred.Password))
	if resp := sendSMTP(t, conn, br, "AUTH PLAIN "+plainToken); !strings.HasPrefix(resp, "235 ") {
		t.Fatalf("AUTH PLAIN expected 235, got %q", resp)
	}

	// 4. VRFY root & EXPN staff
	if resp := sendSMTP(t, conn, br, "VRFY root"); resp != "252 2.0.0 root" {
		t.Fatalf("VRFY root expected 252, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, "EXPN staff"); resp != "252 2.0.0 staff" {
		t.Fatalf("EXPN staff expected 252, got %q", resp)
	}

	// 5. MAIL FROM / RCPT TO / DATA
	if resp := sendSMTP(t, conn, br, "MAIL FROM:<attacker@evil.test>"); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("MAIL FROM expected 250, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, "RCPT TO:<finance@corp.example.test>"); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("RCPT TO expected 250, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, "DATA"); !strings.HasPrefix(resp, "354 ") {
		t.Fatalf("DATA expected 354, got %q", resp)
	}
	msg := "From: attacker@evil.test\r\n" +
		"To: finance@corp.example.test\r\n" +
		"Subject: Urgent Wire Transfer\r\n" +
		"\r\n" +
		"Please process invoice #42 immediately.\r\n" +
		"..dot-stuffed line\r\n" +
		".\r\n"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatalf("write DATA body: %v", err)
	}
	if resp := readSMTPLine(t, br); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("DATA end expected 250, got %q", resp)
	}

	// 6. RSET, NOOP, QUIT
	if resp := sendSMTP(t, conn, br, "RSET"); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("RSET expected 250, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, "NOOP"); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("NOOP expected 250, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, "QUIT"); !strings.HasPrefix(resp, "221 ") {
		t.Fatalf("QUIT expected 221, got %q", resp)
	}

	// 7. Verify telemetry events: cred_redeemed, auth, VRFY request, DATA request.
	events := sink.snapshot()
	var sawRedeemed, sawAuth, sawVrfy, sawData bool
	for _, ev := range events {
		switch ev.Type {
		case "cred_redeemed":
			if ev.Protocol == "smtp" && ev.CampaignID == cred.CampaignID {
				sawRedeemed = true
			}
		case "auth":
			if ev.Protocol == "smtp" && ev.Fields["auth_type"] == "honey_cred" && ev.CampaignID == cred.CampaignID {
				sawAuth = true
			}
		case "request":
			if ev.Protocol != "smtp" {
				continue
			}
			if ev.Fields["cmd"] == "VRFY" && ev.Fields["target"] == "root" {
				sawVrfy = true
			}
			if ev.Fields["cmd"] == "DATA" {
				rcpts, _ := ev.Fields["rcpt_to"].([]string)
				bodyPrev, _ := ev.Fields["body_preview"].(string)
				if ev.Fields["mail_from"] == "attacker@evil.test" &&
					len(rcpts) == 1 && rcpts[0] == "finance@corp.example.test" &&
					ev.Fields["subject"] == "Urgent Wire Transfer" &&
					strings.Contains(bodyPrev, "Please process invoice #42") &&
					strings.Contains(bodyPrev, ".dot-stuffed line") {
					sawData = true
				}
			}
		}
	}
	if !sawRedeemed {
		t.Error("expected cred_redeemed event for honey-cred on smtp")
	}
	if !sawAuth {
		t.Error("expected auth event with auth_type=honey_cred on smtp")
	}
	if !sawVrfy {
		t.Error("expected request event for VRFY root")
	}
	if !sawData {
		t.Error("expected request event for DATA with mail_from, rcpt_to, subject, body_preview")
	}
}

func TestSMTPAuthLoginAndMaskPasswords(t *testing.T) {
	deps, sink := newTestDeps(t, true)
	mod := startTestModule(t, deps, 0)

	conn, err := net.DialTimeout("tcp", mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial smtp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	_ = readSMTPLine(t, br)
	if resp := sendSMTP(t, conn, br, "AUTH LOGIN"); resp != "334 VXNlcm5hbWU6" {
		t.Fatalf("AUTH LOGIN expected username prompt, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, base64.StdEncoding.EncodeToString([]byte("root"))); resp != "334 UGFzc3dvcmQ6" {
		t.Fatalf("AUTH LOGIN expected password prompt, got %q", resp)
	}
	if resp := sendSMTP(t, conn, br, base64.StdEncoding.EncodeToString([]byte("hunter2"))); !strings.HasPrefix(resp, "235 ") {
		t.Fatalf("AUTH LOGIN expected 235, got %q", resp)
	}
	_ = sendSMTP(t, conn, br, "QUIT")

	events := sink.snapshot()
	var found bool
	for _, ev := range events {
		if ev.Type == "auth" && ev.Protocol == "smtp" {
			found = true
			if _, hasPlain := ev.Fields["password"]; hasPlain {
				t.Error("expected plaintext password to be omitted when MaskPasswords=true")
			}
			if ev.Fields["password_masked"] != true {
				t.Errorf("expected password_masked=true, got %v", ev.Fields["password_masked"])
			}
			if ev.Fields["mechanism"] != "LOGIN" {
				t.Errorf("expected mechanism=LOGIN, got %v", ev.Fields["mechanism"])
			}
		}
	}
	if !found {
		t.Fatal("expected auth event for AUTH LOGIN")
	}
}

func TestSMTPGreetingTarpitDelay(t *testing.T) {
	deps, _ := newTestDeps(t, false)
	mod := startTestModule(t, deps, 80*time.Millisecond)

	start := time.Now()
	conn, err := net.DialTimeout("tcp", mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial smtp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	banner := readSMTPLine(t, br)
	elapsed := time.Since(start)
	if !strings.HasPrefix(banner, "220 ") {
		t.Fatalf("expected 220 banner, got %q", banner)
	}
	if elapsed < 60*time.Millisecond {
		t.Fatalf("expected greeting delay >= 60ms, got %v", elapsed)
	}
	_ = sendSMTP(t, conn, br, "QUIT")
}
