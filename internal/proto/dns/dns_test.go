package dns

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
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

func buildTestQuery(id uint16, qname string, qtype uint16) []byte {
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], flagRD) // standard query, RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	pkt = append(pkt, hdr...)

	if qname != "" {
		for _, lbl := range strings.Split(qname, ".") {
			pkt = append(pkt, byte(len(lbl)))
			pkt = append(pkt, []byte(lbl)...)
		}
	}
	pkt = append(pkt, 0x00)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], ClassIN)
	pkt = append(pkt, tail...)
	return pkt
}

func startTestModule(t *testing.T) (*Module, *memSink, context.CancelFunc) {
	t.Helper()
	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	sink := &memSink{}
	deps := &app.Deps{
		Cfg:    config.Default(),
		Seeder: seeder,
		Sink:   sink,
		Limits: limits.New(limits.Config{GlobalMaxConn: 64}),
	}
	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for mod.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if mod.Addr() == "" {
		cancel()
		t.Fatal("dns module did not bind address in time")
	}

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("dns Start returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("dns Start did not exit after cancel")
		}
	})

	return mod, sink, cancel
}

func sendUDPQuery(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return buf[:n]
}

func TestDNSCanaryHit(t *testing.T) {
	mod, sink, _ := startTestModule(t)

	qname := "tok-abc123.canary.corp.local"
	req := buildTestQuery(0x1337, qname, TypeA)
	resp := sendUDPQuery(t, mod.Addr(), req)

	if len(resp) < 12 {
		t.Fatalf("response too short: %d", len(resp))
	}
	if gotID := binary.BigEndian.Uint16(resp[0:2]); gotID != 0x1337 {
		t.Fatalf("response ID = 0x%04x, want 0x1337", gotID)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&flagQR == 0 {
		t.Fatalf("expected QR=1 in response")
	}
	if flags&(1<<7) != 0 {
		t.Fatalf("expected RA=0 (non-recursive) in response")
	}
	if rcode := flags & 0x0F; rcode != RCodeNoError {
		t.Fatalf("rcode = %d, want NOERROR (0)", rcode)
	}
	if ancount := binary.BigEndian.Uint16(resp[6:8]); ancount != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", ancount)
	}
	// Anti-amplification: response must be at most query + 16-byte A record.
	if len(resp) > len(req)+16 {
		t.Fatalf("response size %d exceeds query (%d) + 16", len(resp), len(req))
	}
	// Check synthetic IP 198.51.100.10 at end of response.
	gotIP := net.IP(resp[len(resp)-4:]).String()
	if gotIP != "198.51.100.10" {
		t.Fatalf("A record IP = %s, want 198.51.100.10", gotIP)
	}

	// Verify canary telemetry event.
	deadline := time.Now().Add(time.Second)
	var found bool
	for time.Now().Before(deadline) {
		for _, ev := range sink.snapshot() {
			if ev.Type == "canary" && ev.Canary == "dns_canary" {
				if ev.Fields["qname"] == qname && ev.Fields["qtype"] == "A" && ev.Fields["token"] == "tok-abc123" {
					found = true
					break
				}
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected dns_canary event for %s, got events: %+v", qname, sink.snapshot())
	}
}

func TestDNSTunnelingExfiltration(t *testing.T) {
	mod, sink, _ := startTestModule(t)

	hexLabel := "4a6f686e446f655365637265744b657931323334" // 40 hex chars
	qname := hexLabel + ".exfil.corp.local"
	req := buildTestQuery(0x2222, qname, TypeA)
	_ = sendUDPQuery(t, mod.Addr(), req)

	deadline := time.Now().Add(time.Second)
	var found bool
	for time.Now().Before(deadline) {
		for _, ev := range sink.snapshot() {
			if ev.Type == "intent" &&
				ev.Fields["intent"] == "dns_exfiltration" &&
				ev.Fields["mitre"] == "T1048.003" &&
				ev.Fields["qname"] == qname {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected dns_exfiltration (T1048.003) intent event, got: %+v", sink.snapshot())
	}
}

func TestDNSAnyNoAmplification(t *testing.T) {
	mod, _, _ := startTestModule(t)

	req := buildTestQuery(0x3333, "www.corp.local", TypeANY)
	resp := sendUDPQuery(t, mod.Addr(), req)

	if len(resp) > len(req) {
		t.Fatalf("ANY response (%d bytes) larger than query (%d bytes) — amplification!", len(resp), len(req))
	}
	if len(resp) != dnsHeaderSize {
		t.Fatalf("ANY response length = %d, want minimal %d-byte header", len(resp), dnsHeaderSize)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if rcode := flags & 0x0F; rcode != RCodeRefused && rcode != RCodeNXDomain {
		t.Fatalf("ANY rcode = %d, want REFUSED (5) or NXDOMAIN (3)", rcode)
	}
}

func TestParseQueryCompressionAndProtection(t *testing.T) {
	// Valid packet with compression pointer:
	// Header (12 bytes), then label "sub", then pointer to offset 22 where "canary.local\0" sits.
	pkt := make([]byte, 0, 64)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x4444)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	pkt = append(pkt, hdr...)
	// Offset 12: label "sub" (4 bytes: 3, 's', 'u', 'b')
	pkt = append(pkt, 3, 's', 'u', 'b')
	// Offset 16: pointer to offset 22 (2 bytes: 0xC0, 22)
	pkt = append(pkt, 0xC0, 22)
	// Offset 18: QTYPE A, QCLASS IN (4 bytes)
	pkt = append(pkt, 0x00, 0x01, 0x00, 0x01)
	// Offset 22: "canary.local\0"
	pkt = append(pkt, 6, 'c', 'a', 'n', 'a', 'r', 'y', 5, 'l', 'o', 'c', 'a', 'l', 0)

	q, err := ParseQuery(pkt)
	if err != nil {
		t.Fatalf("ParseQuery valid compressed packet failed: %v", err)
	}
	if q.QName != "sub.canary.local" {
		t.Fatalf("QName = %q, want %q", q.QName, "sub.canary.local")
	}

	// Self-loop pointer at offset 12 -> 12.
	loopPkt := make([]byte, 18)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1)
	loopPkt[12] = 0xC0
	loopPkt[13] = 12
	if _, err := ParseQuery(loopPkt); err == nil {
		t.Fatalf("expected error on compression pointer loop")
	}

	// Oversized packet (> 512 bytes).
	bigPkt := make([]byte, MaxPacketBytes+1)
	binary.BigEndian.PutUint16(bigPkt[4:6], 1)
	if _, err := ParseQuery(bigPkt); err == nil {
		t.Fatalf("expected error on oversized DNS packet")
	}
}

func FuzzParseQuery(f *testing.F) {
	f.Add(buildTestQuery(0x0001, "tok-abc123.canary.corp.local", TypeA))
	f.Add(buildTestQuery(0x0002, "www.example.com", TypeANY))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		q, err := ParseQuery(data)
		if err != nil {
			return
		}
		if len(data) > MaxPacketBytes {
			t.Fatalf("accepted packet larger than %d bytes", MaxPacketBytes)
		}
		// Ensure response builders never panic on any parsed query.
		_ = buildAResponse(data, q)
		_ = buildNXDomainResponse(data, q)
		_ = buildMinimalResponse(q, RCodeRefused)
	})
}
