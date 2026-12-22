package telemetry

import (
	"context"
	"sync/atomic"
	"time"
)

const (
	defaultRingSize      = 8192
	defaultBatchSize     = 128
	defaultFlushInterval = 500 * time.Millisecond
)

// Ring is a non-blocking drop-on-full event ring buffer.
type Ring struct {
	ch         chan Event
	flush      func([]Event)
	dropped    atomic.Uint64
	batchSize  int
	flushEvery time.Duration
}

// NewRing creates a non-blocking ring buffer that invokes flush in batches.
// If size <= 0, defaultRingSize (8192) is used.
func NewRing(size int, flush func([]Event)) *Ring {
	if size <= 0 {
		size = defaultRingSize
	}
	return &Ring{
		ch:         make(chan Event, size),
		flush:      flush,
		batchSize:  defaultBatchSize,
		flushEvery: defaultFlushInterval,
	}
}

// Emit enqueues an event without blocking. If the ring is full, the event is
// dropped and both Dropped() and nectar_ringbuffer_dropped_total are incremented.
func (r *Ring) Emit(ev Event) {
	if ev.SchemaVersion == 0 {
		ev.SchemaVersion = SchemaVersion
	}
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	select {
	case r.ch <- ev:
	default:
		r.dropped.Add(1)
		IncRingDropped()
	}
}

// Run consumes events from the ring and flushes them in batches up to batchSize
// or every flushInterval until ctx is cancelled, then drains and flushes all
// remaining buffered events before returning.
func (r *Ring) Run(ctx context.Context) {
	ticker := time.NewTicker(r.flushEvery)
	defer ticker.Stop()

	batch := make([]Event, 0, r.batchSize)
	flushBatch := func() {
		if len(batch) == 0 {
			return
		}
		if r.flush != nil {
			r.flush(batch)
		}
		batch = make([]Event, 0, r.batchSize)
	}

	for {
		select {
		case ev := <-r.ch:
			batch = append(batch, ev)
			if len(batch) >= r.batchSize {
				flushBatch()
			}
		case <-ticker.C:
			flushBatch()
		case <-ctx.Done():
			for {
				select {
				case ev := <-r.ch:
					batch = append(batch, ev)
					if len(batch) >= r.batchSize {
						flushBatch()
					}
				default:
					flushBatch()
					return
				}
			}
		}
	}
}

// Dropped returns the total number of events dropped due to a full ring buffer.
func (r *Ring) Dropped() uint64 {
	return r.dropped.Load()
}
