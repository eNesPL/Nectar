package ftp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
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

func newTestDeps(t *testing.T, maskPasswords bool, maxQuarantineMB int) (*app.Deps, *memSink) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Privacy.MaskPasswords = maskPasswords
	cfg.Retention.MaxQuarantineMB = maxQuarantineMB

	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	sink := &memSink{}
	creds := honeycreds.New(seeder, sink, nil)
	id := &identity.Identity{
		Persona:    "web-app-stack",
		Hostname:   "web-prod-01",
		Domain:     "internal.corpnet.io",
		VFSProfile: "linux",
		BootTime:   time.Date(2026, 11, 2, 4, 17, 23, 0, time.UTC),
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

func startTestModule(t *testing.T, deps *app.Deps) (*Module, context.CancelFunc) {
	t.Helper()
	mod := New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1:0",
	}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for mod.Addr() == "" {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("ftp module did not bind listener in time")
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("ftp Start returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("ftp Start did not stop in time")
		}
	})
	return mod, cancel
}

func readFTPLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read ftp line: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

func sendFTP(t *testing.T, conn net.Conn, br *bufio.Reader, cmd string) string {
	t.Helper()
	if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
		t.Fatalf("write %q: %v", cmd, err)
	}
	return readFTPLine(t, br)
}

func parsePASVAddr(t *testing.T, resp string) string {
	t.Helper()
	l := strings.IndexByte(resp, '(')
	r := strings.IndexByte(resp, ')')
	if l < 0 || r <= l {
		t.Fatalf("invalid PASV response: %q", resp)
	}
	parts := strings.Split(resp[l+1:r], ",")
	if len(parts) != 6 {
		t.Fatalf("expected 6 PASV tuple elements, got %q", resp)
	}
	p1, err1 := strconv.Atoi(parts[4])
	p2, err2 := strconv.Atoi(parts[5])
	if err1 != nil || err2 != nil {
		t.Fatalf("invalid PASV port tuple in %q", resp)
	}
	port := (p1 << 8) | p2
	return fmt.Sprintf("%s.%s.%s.%s:%d", parts[0], parts[1], parts[2], parts[3], port)
}

func TestFTPFullSessionHoneyCredAndQuarantine(t *testing.T) {
	deps, sink := newTestDeps(t, false, 64)
	mod, _ := startTestModule(t, deps)

	// Issue a honey-cred from HTTP to test cross-protocol redemption on FTP.
	cred := deps.Creds.Issue("http-campaign-seed", "iphash_orig", "http")

	conn, err := net.DialTimeout("tcp", mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ftp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)

	// 1. Greeting
	banner := readFTPLine(t, br)
	if banner != "220 (vsFTPd 3.0.5)" {
		t.Fatalf("unexpected banner: %q", banner)
	}

	// 2. USER / PASS with honey-cred
	if resp := sendFTP(t, conn, br, "USER "+cred.Username); !strings.HasPrefix(resp, "331 ") {
		t.Fatalf("USER expected 331, got %q", resp)
	}
	if resp := sendFTP(t, conn, br, "PASS "+cred.Password); !strings.HasPrefix(resp, "230 ") {
		t.Fatalf("PASS expected 230, got %q", resp)
	}

	// 3. Basic commands: SYST, FEAT, TYPE, NOOP, PORT refusal
	if resp := sendFTP(t, conn, br, "SYST"); resp != "215 UNIX Type: L8" {
		t.Fatalf("SYST unexpected: %q", resp)
	}
	if _, err := io.WriteString(conn, "FEAT\r\n"); err != nil {
		t.Fatalf("write FEAT: %v", err)
	}
	featFirst := readFTPLine(t, br)
	if !strings.HasPrefix(featFirst, "211-") {
		t.Fatalf("FEAT expected 211-, got %q", featFirst)
	}
	for {
		l := readFTPLine(t, br)
		if strings.HasPrefix(l, "211 ") {
			break
		}
	}
	if resp := sendFTP(t, conn, br, "TYPE I"); !strings.HasPrefix(resp, "200 ") {
		t.Fatalf("TYPE I expected 200, got %q", resp)
	}
	if resp := sendFTP(t, conn, br, "NOOP"); !strings.HasPrefix(resp, "200 ") {
		t.Fatalf("NOOP expected 200, got %q", resp)
	}
	if resp := sendFTP(t, conn, br, "PORT 127,0,0,1,4,1"); !strings.HasPrefix(resp, "502 ") {
		t.Fatalf("PORT expected 502, got %q", resp)
	}

	// 4. PWD & CWD /opt/app
	pwdResp := sendFTP(t, conn, br, "PWD")
	if !strings.HasPrefix(pwdResp, "257 ") {
		t.Fatalf("PWD expected 257, got %q", pwdResp)
	}
	if resp := sendFTP(t, conn, br, "CWD /opt/app"); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("CWD /opt/app expected 250, got %q", resp)
	}
	pwdResp = sendFTP(t, conn, br, "PWD")
	if !strings.Contains(pwdResp, `"/opt/app"`) {
		t.Fatalf("expected PWD /opt/app, got %q", pwdResp)
	}

	// 5. PASV + LIST
	pasvResp := sendFTP(t, conn, br, "PASV")
	if !strings.HasPrefix(pasvResp, "227 ") {
		t.Fatalf("PASV expected 227, got %q", pasvResp)
	}
	dataAddr := parsePASVAddr(t, pasvResp)
	dataConn, err := net.DialTimeout("tcp", dataAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial PASV for LIST: %v", err)
	}
	if resp := sendFTP(t, conn, br, "LIST"); !strings.HasPrefix(resp, "150 ") {
		_ = dataConn.Close()
		t.Fatalf("LIST expected 150, got %q", resp)
	}
	listBytes, err := io.ReadAll(dataConn)
	_ = dataConn.Close()
	if err != nil {
		t.Fatalf("read LIST data: %v", err)
	}
	if resp := readFTPLine(t, br); !strings.HasPrefix(resp, "226 ") {
		t.Fatalf("LIST completion expected 226, got %q", resp)
	}
	if !strings.Contains(string(listBytes), ".env") {
		t.Fatalf("expected .env in /opt/app LIST output, got:\n%s", string(listBytes))
	}

	// 6. PASV + RETR .env
	pasvResp = sendFTP(t, conn, br, "PASV")
	dataAddr = parsePASVAddr(t, pasvResp)
	dataConn, err = net.DialTimeout("tcp", dataAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial PASV for RETR: %v", err)
	}
	if resp := sendFTP(t, conn, br, "RETR .env"); !strings.HasPrefix(resp, "150 ") {
		_ = dataConn.Close()
		t.Fatalf("RETR expected 150, got %q", resp)
	}
	envBytes, err := io.ReadAll(dataConn)
	_ = dataConn.Close()
	if err != nil {
		t.Fatalf("read RETR data: %v", err)
	}
	if resp := readFTPLine(t, br); !strings.HasPrefix(resp, "226 ") {
		t.Fatalf("RETR completion expected 226, got %q", resp)
	}
	if len(envBytes) < 100 {
		t.Fatalf("expected substantial .env content from VFS, got %d bytes", len(envBytes))
	}

	// 7. PASV + STOR malware.bin
	payload := []byte("ELF-FAKE-MALWARE-PAYLOAD-TEST-1234567890")
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	pasvResp = sendFTP(t, conn, br, "PASV")
	dataAddr = parsePASVAddr(t, pasvResp)
	dataConn, err = net.DialTimeout("tcp", dataAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial PASV for STOR: %v", err)
	}
	if resp := sendFTP(t, conn, br, "STOR malware.bin"); !strings.HasPrefix(resp, "150 ") {
		_ = dataConn.Close()
		t.Fatalf("STOR expected 150, got %q", resp)
	}
	if _, err := dataConn.Write(payload); err != nil {
		_ = dataConn.Close()
		t.Fatalf("write STOR payload: %v", err)
	}
	_ = dataConn.Close()
	if resp := readFTPLine(t, br); !strings.HasPrefix(resp, "226 ") {
		t.Fatalf("STOR completion expected 226, got %q", resp)
	}

	// Verify quarantined file on disk.
	qPath := filepath.Join(deps.Cfg.DataDir, "quarantine", expectedHex)
	gotData, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatalf("expected quarantined file at %s: %v", qPath, err)
	}
	if string(gotData) != string(payload) {
		t.Fatalf("quarantined data mismatch: got %q, want %q", string(gotData), string(payload))
	}

	// 8. CDUP + QUIT
	if resp := sendFTP(t, conn, br, "CDUP"); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("CDUP expected 250, got %q", resp)
	}
	if resp := sendFTP(t, conn, br, "QUIT"); !strings.HasPrefix(resp, "221 ") {
		t.Fatalf("QUIT expected 221, got %q", resp)
	}

	// 9. Verify telemetry events: cred_redeemed, auth, command (RETR with tokens/bytes), upload.
	events := sink.snapshot()
	var sawRedeemed, sawAuth, sawRetr, sawUpload bool
	for _, ev := range events {
		switch ev.Type {
		case "cred_redeemed":
			if ev.Protocol == "ftp" && ev.CampaignID == cred.CampaignID {
				sawRedeemed = true
			}
		case "auth":
			if ev.Protocol == "ftp" && ev.Fields["auth_type"] == "honey_cred" && ev.CampaignID == cred.CampaignID {
				sawAuth = true
			}
		case "command":
			if ev.Protocol == "ftp" && ev.Fields["cmd"] == "RETR" && ev.BytesSent == int64(len(envBytes)) && ev.Tokens.O200k > 0 {
				sawRetr = true
			}
		case "upload":
			if ev.Protocol == "ftp" &&
				ev.Fields["sha256"] == expectedHex &&
				ev.Fields["filename"] == "malware.bin" &&
				ev.Fields["quarantined"] == true &&
				ev.Fields["size_bytes"] == int64(len(payload)) {
				sawUpload = true
			}
		}
	}
	if !sawRedeemed {
		t.Error("expected cred_redeemed event for honey-cred on ftp")
	}
	if !sawAuth {
		t.Error("expected auth event with auth_type=honey_cred and linked campaign_id")
	}
	if !sawRetr {
		t.Error("expected command event for RETR with bytes_sent and non-zero tokens")
	}
	if !sawUpload {
		t.Error("expected upload event with matching sha256, filename, size_bytes, and quarantined=true")
	}
}

func TestFTPMaskPasswordsAndAcceptAll(t *testing.T) {
	deps, sink := newTestDeps(t, true, 64)
	mod, _ := startTestModule(t, deps)

	conn, err := net.DialTimeout("tcp", mod.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ftp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	_ = readFTPLine(t, br)
	_ = sendFTP(t, conn, br, "USER admin")
	resp := sendFTP(t, conn, br, "PASS supersecret123")
	if !strings.HasPrefix(resp, "230 ") {
		t.Fatalf("expected accept-all 230, got %q", resp)
	}
	_ = sendFTP(t, conn, br, "QUIT")

	events := sink.snapshot()
	var found bool
	for _, ev := range events {
		if ev.Type == "auth" && ev.Protocol == "ftp" {
			found = true
			if _, hasPlain := ev.Fields["password"]; hasPlain {
				t.Error("expected plaintext password to be omitted when MaskPasswords=true")
			}
			if ev.Fields["password_masked"] != true {
				t.Errorf("expected password_masked=true, got %v", ev.Fields["password_masked"])
			}
			if ev.Fields["username_class"] != "admin" {
				t.Errorf("expected username_class=admin, got %v", ev.Fields["username_class"])
			}
		}
	}
	if !found {
		t.Fatal("expected auth event for masked login")
	}
}
