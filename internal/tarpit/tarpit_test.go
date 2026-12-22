package tarpit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestControllerAdaptiveBounds(t *testing.T) {
	c := NewController()

	// Default rate starts within bounds.
	start := c.RateBytesPerSec("http")
	if start < MinRateBytesPerSec || start > MaxRateBytesPerSec {
		t.Fatalf("initial rate %d out of bounds [%d, %d]", start, MinRateBytesPerSec, MaxRateBytesPerSec)
	}

	// Low completion ratios must increase rate up to MaxRateBytesPerSec and never exceed it.
	for i := 0; i < 40; i++ {
		c.Report("http", false, 0.4)
		r := c.RateBytesPerSec("http")
		if r < MinRateBytesPerSec || r > MaxRateBytesPerSec {
			t.Fatalf("step %d: rate %d out of bounds", i, r)
		}
	}
	high := c.RateBytesPerSec("http")
	if high <= start {
		t.Fatalf("expected rate to increase from %d, got %d", start, high)
	}
	if high != MaxRateBytesPerSec {
		t.Fatalf("expected rate to saturate at %d, got %d", MaxRateBytesPerSec, high)
	}

	// High completion ratios must decrease rate down toward MinRateBytesPerSec and never drop below it.
	for i := 0; i < 80; i++ {
		c.Report("http", true, 1.0)
		r := c.RateBytesPerSec("http")
		if r < MinRateBytesPerSec || r > MaxRateBytesPerSec {
			t.Fatalf("step %d: rate %d out of bounds", i, r)
		}
	}
	low := c.RateBytesPerSec("http")
	if low >= high {
		t.Fatalf("expected rate to decrease from %d, got %d", high, low)
	}
	if low != MinRateBytesPerSec {
		t.Fatalf("expected rate to settle at %d, got %d", MinRateBytesPerSec, low)
	}

	// Separate protocol remains unaffected.
	if got := c.RateBytesPerSec("mcp"); got != DefaultRateBytesPerSec {
		t.Fatalf("expected independent default for mcp (%d), got %d", DefaultRateBytesPerSec, got)
	}
}

func TestDripWriterCompletenessAndFlush(t *testing.T) {
	c := NewController()
	// Speed up to 12 KB/s so the test stays quick.
	for i := 0; i < 20; i++ {
		c.Report("fast", false, 0.2)
	}

	var buf bytes.Buffer
	var flushes atomic.Int32
	dw := c.DripWriter(&buf, func() { flushes.Add(1) }, "fast", 5*time.Second)
	defer dw.Close()

	payload := bytes.Repeat([]byte("A"), 2500)
	n, err := dw.Write(payload)
	if err != nil {
		t.Fatalf("DripWriter.Write failed: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("short write: %d != %d", n, len(payload))
	}
	if !bytes.Equal(buf.Bytes(), payload) {
		t.Fatal("written payload mismatch")
	}
	if flushes.Load() < 2 {
		t.Fatalf("expected multiple flushes for chunked write, got %d", flushes.Load())
	}
}

func TestDripWriterRespectsMaxDuration(t *testing.T) {
	c := NewController()
	// Slow down to 3 KB/s.
	for i := 0; i < 60; i++ {
		c.Report("slow", true, 1.0)
	}

	var buf bytes.Buffer
	dw := c.DripWriter(&buf, nil, "slow", 180*time.Millisecond)
	defer dw.Close()

	payload := bytes.Repeat([]byte("B"), 16384)
	start := time.Now()
	n, err := dw.Write(payload)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v (n=%d)", err, n)
	}
	if n >= len(payload) {
		t.Fatalf("expected partial write before deadline, wrote all %d bytes", n)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("DripWriter exceeded maxDur by too much: %v", elapsed)
	}
}

func TestEndlesshBannerAndCancel(t *testing.T) {
	c := NewController()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Endlessh(ctx, server)
	}()

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(client)
	line, err := reader.ReadString('\n')
	if err != nil {
		cancel()
		t.Fatalf("failed reading endlessh line: %v", err)
	}
	if !strings.HasSuffix(line, "\r\n") {
		cancel()
		t.Fatalf("expected CRLF terminator, got %q", line)
	}
	if strings.HasPrefix(line, "SSH-") {
		cancel()
		t.Fatalf("endlessh line must not start with SSH-: %q", line)
	}
	if len(line) > endlesshMaxLineLen {
		cancel()
		t.Fatalf("endlessh line exceeds %d bytes: %d", endlesshMaxLineLen, len(line))
	}

	// Cancel must stop Endlessh promptly without waiting for the full 1-3s interval.
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Endlessh did not exit promptly after context cancel")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("Endlessh took too long to stop: %v", time.Since(start))
	}
}

func TestRandomBannerLineInvariants(t *testing.T) {
	for i := 0; i < 1000; i++ {
		line := randomBannerLine()
		if len(line) == 0 || len(line) > endlesshMaxLineLen {
			t.Fatalf("invalid banner length: %d", len(line))
		}
		if !strings.HasSuffix(line, "\r\n") {
			t.Fatalf("missing CRLF: %q", line)
		}
		if strings.HasPrefix(line, "SSH-") {
			t.Fatalf("forbidden SSH- prefix: %q", line)
		}
	}
}
