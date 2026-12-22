package heralding

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type memSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *memSink) Emit(ev telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *memSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func (s *memSink) waitFor(t *testing.T, pred func(telemetry.Event) bool) telemetry.Event {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range s.snapshot() {
			if pred(ev) {
				return ev
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for expected telemetry event; have %d events", len(s.snapshot()))
	return telemetry.Event{}
}

func newTestDeps(t *testing.T, maskPasswords bool) (*app.Deps, *memSink) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Privacy.MaskPasswords = maskPasswords

	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	sink := &memSink{}
	creds := honeycreds.New(seeder, sink, nil)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       50,
		MaxConnPerSubnet24: 100,
		GlobalMaxConn:      200,
	})
	return &app.Deps{
		Cfg:    cfg,
		Seeder: seeder,
		Sink:   sink,
		Creds:  creds,
		Limits: lim,
	}, sink
}

func waitForAddrs(t *testing.T, mod *Module, want int) map[string]string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addrs := mod.Addrs()
		if len(addrs) >= want {
			return addrs
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d heralding listeners, got %v", want, mod.Addrs())
	return nil
}

func TestStartAndAllProtocols(t *testing.T) {
	deps, sink := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1",
		Ports:   []int{0, 0, 0, 0},
	}).(*Module)

	if mod.Name() != "heralding" {
		t.Fatalf("Name() = %q, want heralding", mod.Name())
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()
	defer func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("Start returned error: %v", err)
		}
	}()

	addrs := waitForAddrs(t, mod, 4)
	for _, proto := range []string{"pop3", "imap", "vnc", "socks5"} {
		if addrs[proto] == "" {
			t.Fatalf("missing bound addr for %s", proto)
		}
	}

	// Issue a honey-cred to test redemption across POP3, IMAP, and Socks5.
	cred := deps.Creds.Issue("campaign-seed-1", "deadbeef01020304", "http")

	t.Run("POP3", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addrs["pop3"], 2*time.Second)
		if err != nil {
			t.Fatalf("dial pop3: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)

		banner, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read banner: %v", err)
		}
		if banner != "+OK Dovecot ready.\r\n" {
			t.Fatalf("unexpected POP3 banner: %q", banner)
		}

		// CAPA
		_, _ = io.WriteString(conn, "CAPA\r\n")
		line, _ := br.ReadString('\n')
		if !strings.HasPrefix(line, "+OK") {
			t.Fatalf("CAPA response: %q", line)
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("CAPA body read: %v", err)
			}
			if l == ".\r\n" {
				break
			}
		}

		// USER + PASS (honey-cred)
		_, _ = io.WriteString(conn, "USER "+cred.Username+"\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "+OK") {
			t.Fatalf("USER response: %q", l)
		}
		_, _ = io.WriteString(conn, "PASS "+cred.Password+"\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "+OK") {
			t.Fatalf("PASS response: %q", l)
		}

		// STAT + LIST + QUIT
		_, _ = io.WriteString(conn, "STAT\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "+OK 0 0") {
			t.Fatalf("STAT response: %q", l)
		}
		_, _ = io.WriteString(conn, "LIST\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "+OK") {
			t.Fatalf("LIST response: %q", l)
		}
		if l, _ := br.ReadString('\n'); l != ".\r\n" {
			t.Fatalf("LIST terminator: %q", l)
		}
		_, _ = io.WriteString(conn, "QUIT\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "+OK") {
			t.Fatalf("QUIT response: %q", l)
		}

		authEv := sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "auth" && ev.Protocol == "pop3" && ev.Fields["username"] == cred.Username
		})
		if authEv.Fields["password"] != cred.Password {
			t.Fatalf("POP3 password = %v, want %q", authEv.Fields["password"], cred.Password)
		}
		if authEv.Fields["auth_type"] != "honey_cred" {
			t.Fatalf("POP3 auth_type = %v, want honey_cred", authEv.Fields["auth_type"])
		}
		sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "cred_redeemed" && ev.Protocol == "pop3" && ev.Fields["cred_id"] == cred.ID
		})
	})

	t.Run("IMAP", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addrs["imap"], 2*time.Second)
		if err != nil {
			t.Fatalf("dial imap: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)

		banner, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read banner: %v", err)
		}
		if banner != "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] Dovecot ready.\r\n" {
			t.Fatalf("unexpected IMAP banner: %q", banner)
		}

		_, _ = io.WriteString(conn, "a1 CAPABILITY\r\n")
		capLine, _ := br.ReadString('\n')
		if !strings.HasPrefix(capLine, "* CAPABILITY") {
			t.Fatalf("CAPABILITY line: %q", capLine)
		}
		capOK, _ := br.ReadString('\n')
		if !strings.HasPrefix(capOK, "a1 OK") {
			t.Fatalf("CAPABILITY status: %q", capOK)
		}

		_, _ = io.WriteString(conn, `a2 LOGIN "`+cred.Username+`" "`+cred.Password+`"`+"\r\n")
		loginResp, _ := br.ReadString('\n')
		if !strings.HasPrefix(loginResp, "a2 OK") {
			t.Fatalf("LOGIN response: %q", loginResp)
		}

		_, _ = io.WriteString(conn, "a3 LOGOUT\r\n")
		bye, _ := br.ReadString('\n')
		if !strings.HasPrefix(bye, "* BYE") {
			t.Fatalf("LOGOUT bye: %q", bye)
		}
		logoutOK, _ := br.ReadString('\n')
		if !strings.HasPrefix(logoutOK, "a3 OK") {
			t.Fatalf("LOGOUT ok: %q", logoutOK)
		}

		authEv := sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "auth" && ev.Protocol == "imap" && ev.Fields["username"] == cred.Username
		})
		if authEv.Fields["password"] != cred.Password {
			t.Fatalf("IMAP password = %v, want %q", authEv.Fields["password"], cred.Password)
		}
		sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "cred_redeemed" && ev.Protocol == "imap" && ev.Fields["cred_id"] == cred.ID
		})
	})

	t.Run("VNC", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addrs["vnc"], 2*time.Second)
		if err != nil {
			t.Fatalf("dial vnc: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		ver := make([]byte, 12)
		if _, err := io.ReadFull(conn, ver); err != nil {
			t.Fatalf("read VNC version: %v", err)
		}
		if string(ver) != "RFB 003.008\n" {
			t.Fatalf("VNC version = %q, want RFB 003.008\\n", string(ver))
		}
		_, _ = conn.Write([]byte("RFB 003.008\n"))

		secTypes := make([]byte, 2)
		if _, err := io.ReadFull(conn, secTypes); err != nil {
			t.Fatalf("read sec types: %v", err)
		}
		if secTypes[0] != 1 || secTypes[1] != 2 {
			t.Fatalf("VNC secTypes = %v, want [1 2]", secTypes)
		}
		_, _ = conn.Write([]byte{0x02})

		challenge := make([]byte, 16)
		if _, err := io.ReadFull(conn, challenge); err != nil {
			t.Fatalf("read challenge: %v", err)
		}

		fakeResp := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
		_, _ = conn.Write(fakeResp)

		resultBuf := make([]byte, 4)
		if _, err := io.ReadFull(conn, resultBuf); err != nil {
			t.Fatalf("read SecurityResult: %v", err)
		}
		if got := binary.BigEndian.Uint32(resultBuf); got != 1 {
			t.Fatalf("VNC SecurityResult = %d, want 1 (Failed)", got)
		}

		wantRespHex := hex.EncodeToString(fakeResp)
		authEv := sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "auth" && ev.Protocol == "vnc"
		})
		if authEv.Fields["response_hex"] != wantRespHex {
			t.Fatalf("VNC response_hex = %v, want %q", authEv.Fields["response_hex"], wantRespHex)
		}
		if authEv.Fields["challenge_hex"] != hex.EncodeToString(challenge) {
			t.Fatalf("VNC challenge_hex mismatch")
		}
	})

	t.Run("Socks5_Auth_And_ConnectIOC", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addrs["socks5"], 2*time.Second)
		if err != nil {
			t.Fatalf("dial socks5: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		// Greeting: VER=5, NMETHODS=1, METHOD=0x02 (Username/Password)
		_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
		choice := make([]byte, 2)
		if _, err := io.ReadFull(conn, choice); err != nil {
			t.Fatalf("read method choice: %v", err)
		}
		if choice[0] != 0x05 || choice[1] != 0x02 {
			t.Fatalf("method choice = %v, want [5 2]", choice)
		}

		// RFC 1929 auth with honey-cred
		authReq := []byte{0x01, byte(len(cred.Username))}
		authReq = append(authReq, cred.Username...)
		authReq = append(authReq, byte(len(cred.Password)))
		authReq = append(authReq, cred.Password...)
		_, _ = conn.Write(authReq)

		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			t.Fatalf("read auth resp: %v", err)
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			t.Fatalf("auth resp = %v, want [1 0]", authResp)
		}

		// CONNECT to domain "c2.evil.example:4444"
		domain := "c2.evil.example"
		connectReq := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
		connectReq = append(connectReq, domain...)
		connectReq = append(connectReq, 0x11, 0x5c) // 4444 big-endian
		_, _ = conn.Write(connectReq)

		connectResp := make([]byte, 10)
		if _, err := io.ReadFull(conn, connectResp); err != nil {
			t.Fatalf("read connect resp: %v", err)
		}
		if connectResp[0] != 0x05 || connectResp[1] != 0x05 {
			t.Fatalf("connect resp = %v, want VER=5 REP=0x05 (Connection refused)", connectResp)
		}

		// Verify auth + honey-cred redemption + CONNECT IOC request event
		sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "auth" && ev.Protocol == "socks5" && ev.Fields["username"] == cred.Username
		})
		sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "cred_redeemed" && ev.Protocol == "socks5" && ev.Fields["cred_id"] == cred.ID
		})
		reqEv := sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "request" && ev.Protocol == "socks5"
		})
		if reqEv.Fields["target"] != "c2.evil.example:4444" {
			t.Fatalf("socks5 target = %v, want c2.evil.example:4444", reqEv.Fields["target"])
		}
		if reqEv.Fields["cmd"] != "CONNECT" {
			t.Fatalf("socks5 cmd = %v, want CONNECT", reqEv.Fields["cmd"])
		}
	})
}

func TestMaskPasswords(t *testing.T) {
	deps, sink := newTestDeps(t, true)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Test POP3 masking via net.Pipe
	c1, s1 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServePOP3(ctx, s1)
	}()
	br := bufio.NewReader(c1)
	_, _ = br.ReadString('\n') // banner
	_, _ = io.WriteString(c1, "USER alice\r\n")
	_, _ = br.ReadString('\n')
	_, _ = io.WriteString(c1, "PASS SuperSecret123!\r\n")
	_, _ = br.ReadString('\n')
	_, _ = io.WriteString(c1, "QUIT\r\n")
	_, _ = br.ReadString('\n')
	_ = c1.Close()
	<-done

	ev := sink.waitFor(t, func(ev telemetry.Event) bool {
		return ev.Type == "auth" && ev.Protocol == "pop3"
	})
	if _, hasPlain := ev.Fields["password"]; hasPlain {
		t.Fatalf("expected plaintext password to be omitted when MaskPasswords=true")
	}
	if ev.Fields["password_masked"] != true {
		t.Fatalf("password_masked = %v, want true", ev.Fields["password_masked"])
	}
	if ev.Fields["password_len"] != len("SuperSecret123!") {
		t.Fatalf("password_len = %v, want %d", ev.Fields["password_len"], len("SuperSecret123!"))
	}
	if sha, ok := ev.Fields["password_sha256"].(string); !ok || len(sha) != 16 {
		t.Fatalf("password_sha256 = %v, want 16-char hex", ev.Fields["password_sha256"])
	}
}

func TestSocks5ConnectIPv4(t *testing.T) {
	deps, sink := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c1, s1 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeSocks5(ctx, s1)
	}()

	// Offer no-auth (0x00) only
	_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
	choice := make([]byte, 2)
	_, _ = io.ReadFull(c1, choice)
	if choice[0] != 0x05 || choice[1] != 0x00 {
		t.Fatalf("choice = %v, want [5 0]", choice)
	}

	// CONNECT 198.51.100.7:8080
	_, _ = c1.Write([]byte{0x05, 0x01, 0x00, 0x01, 198, 51, 100, 7, 0x1f, 0x90})
	resp := make([]byte, 10)
	_, _ = io.ReadFull(c1, resp)
	if resp[1] != 0x05 {
		t.Fatalf("reply code = 0x%02x, want 0x05", resp[1])
	}
	_ = c1.Close()
	<-done

	ev := sink.waitFor(t, func(ev telemetry.Event) bool {
		return ev.Type == "request" && ev.Protocol == "socks5"
	})
	if ev.Fields["target"] != "198.51.100.7:8080" {
		t.Fatalf("target = %v, want 198.51.100.7:8080", ev.Fields["target"])
	}
}
