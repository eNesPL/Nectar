package honeytrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/tarpit"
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

func newTestDeps(t *testing.T) (*app.Deps, *memSink) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	seeder := core.NewSeeder([]byte("fedcba9876543210fedcba9876543210"), nil)
	sink := &memSink{}
	lim := limits.New(limits.Config{
		MaxConnPerIP:       50,
		MaxConnPerSubnet24: 100,
		GlobalMaxConn:      200,
	})
	return &app.Deps{
		Cfg:    cfg,
		Seeder: seeder,
		Sink:   sink,
		Limits: lim,
		Tarpit: tarpit.NewController(),
	}, sink
}

func TestStartTwoPortsAndCapturePayload(t *testing.T) {
	deps, sink := newTestDeps(t)
	mod := New(deps, config.ModuleConfig{
		Enabled: true,
		Bind:    "127.0.0.1",
		Ports:   []int{0, 0},
	}).(*Module)
	mod.SetTarpitEnabled(false)

	if mod.Name() != "tcp_sink" {
		t.Fatalf("Name() = %q, want tcp_sink", mod.Name())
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

	// Wait until both listeners are bound.
	var addrs []string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addrs = mod.Addrs()
		if len(addrs) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 bound addrs, got %v", addrs)
	}

	payloads := [][]byte{
		[]byte("HELLO-SCANNER\x00\xff!"),
		[]byte("GET / HTTP/1.0\r\n\r\n"),
	}

	for i, addr := range addrs {
		_, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("SplitHostPort(%q): %v", addr, err)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatalf("Atoi(%q): %v", portStr, err)
		}

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		_, err = conn.Write(payloads[i])
		if err != nil {
			t.Fatalf("write payload %d: %v", i, err)
		}
		_ = conn.Close()

		wantSum := sha256.Sum256(payloads[i])
		wantSHA := hex.EncodeToString(wantSum[:])
		wantHex := hex.EncodeToString(payloads[i])

		ev := sink.waitFor(t, func(ev telemetry.Event) bool {
			return ev.Type == "request" && ev.Protocol == "tcp_sink" && ev.Fields["dst_port"] == portNum
		})
		if ev.Fields["first_bytes_len"] != len(payloads[i]) {
			t.Fatalf("port %d first_bytes_len = %v, want %d", portNum, ev.Fields["first_bytes_len"], len(payloads[i]))
		}
		if ev.Fields["first_bytes_hex"] != wantHex {
			t.Fatalf("port %d first_bytes_hex = %v, want %q", portNum, ev.Fields["first_bytes_hex"], wantHex)
		}
		if ev.Fields["sha256"] != wantSHA {
			t.Fatalf("port %d sha256 = %v, want %q", portNum, ev.Fields["sha256"], wantSHA)
		}
		ascii, ok := ev.Fields["first_bytes_ascii"].(string)
		if !ok || len(ascii) != len(payloads[i]) {
			t.Fatalf("port %d first_bytes_ascii = %v, invalid", portNum, ev.Fields["first_bytes_ascii"])
		}
		if i == 0 && ascii != "HELLO-SCANNER..!" {
			t.Fatalf("first_bytes_ascii = %q, want %q", ascii, "HELLO-SCANNER..!")
		}
	}
}

func TestServeConnWithTarpit(t *testing.T) {
	deps, sink := newTestDeps(t)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)
	mod.SetTarpitEnabled(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mod.ServeConn(ctx, server, 31337)
	}()

	_, err := client.Write([]byte("probe-data"))
	if err != nil {
		t.Fatalf("client write: %v", err)
	}

	// Expect telemetry event first.
	ev := sink.waitFor(t, func(ev telemetry.Event) bool {
		return ev.Type == "request" && ev.Protocol == "tcp_sink" && ev.Fields["dst_port"] == 31337
	})
	if ev.Fields["first_bytes_ascii"] != "probe-data" {
		t.Fatalf("first_bytes_ascii = %v, want probe-data", ev.Fields["first_bytes_ascii"])
	}

	// Expect Endlessh tarpit to emit at least one banner line immediately.
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := client.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("expected tarpit bytes, got n=%d err=%v", n, err)
	}

	cancel()
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not exit after context cancellation")
	}
}
