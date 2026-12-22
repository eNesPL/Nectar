package telemetry

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRingDefaultSizeAndMetadata(t *testing.T) {
	var mu sync.Mutex
	var got []Event

	r := NewRing(0, func(batch []Event) {
		mu.Lock()
		got = append(got, batch...)
		mu.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()

	r.Emit(Event{Type: "request", Protocol: "http"})
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("expected 1 flushed event, got %d", len(got))
	}
	if got[0].SchemaVersion != SchemaVersion {
		t.Fatalf("expected schema_version=%d, got %d", SchemaVersion, got[0].SchemaVersion)
	}
	if got[0].TS.IsZero() {
		t.Fatal("expected non-zero TS")
	}
}

func TestRingNonBlockingDropOnFull(t *testing.T) {
	r := NewRing(4, func([]Event) {})

	for i := 0; i < 10; i++ {
		r.Emit(Event{Type: "request", Protocol: "http"})
	}
	if dropped := r.Dropped(); dropped != 6 {
		t.Fatalf("expected 6 dropped events, got %d", dropped)
	}

	var flushed int
	ctx, cancel := context.WithCancel(context.Background())
	r.flush = func(batch []Event) {
		flushed += len(batch)
	}
	cancel()
	r.Run(ctx)

	if flushed != 4 {
		t.Fatalf("expected 4 remaining events flushed on cancel, got %d", flushed)
	}
}

func TestRingFlushOnCancelDrainsAll(t *testing.T) {
	var mu sync.Mutex
	var flushed int

	const total = 300
	r := NewRing(total+10, func(batch []Event) {
		mu.Lock()
		flushed += len(batch)
		mu.Unlock()
	})

	for i := 0; i < total; i++ {
		r.Emit(Event{Type: "request", Protocol: "ssh"})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.Run(ctx)

	mu.Lock()
	defer mu.Unlock()
	if flushed != total {
		t.Fatalf("expected %d events drained on cancel, got %d", total, flushed)
	}
	if r.Dropped() != 0 {
		t.Fatalf("expected 0 dropped, got %d", r.Dropped())
	}
}

func TestRingPeriodicFlush(t *testing.T) {
	flushedCh := make(chan int, 1)
	r := NewRing(16, func(batch []Event) {
		flushedCh <- len(batch)
	})
	r.flushEvery = 25 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()

	r.Emit(Event{Type: "canary", Protocol: "dns"})

	select {
	case n := <-flushedCh:
		if n != 1 {
			t.Fatalf("expected batch size 1, got %d", n)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for periodic flush")
	}

	cancel()
	<-done
}
