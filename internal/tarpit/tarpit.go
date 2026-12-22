package tarpit

import (
	"context"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// MinRateBytesPerSec is the lower bound for adaptive slow-drip throughput (3 KB/s).
	MinRateBytesPerSec = 3072
	// MaxRateBytesPerSec is the upper bound for adaptive slow-drip throughput (12 KB/s).
	MaxRateBytesPerSec = 12288
	// DefaultRateBytesPerSec is the initial slow-drip throughput (6 KB/s).
	DefaultRateBytesPerSec = 6144

	completionLowThreshold  = 0.85
	completionHighThreshold = 0.92
	emaAlpha                = 0.2

	endlesshMaxLineLen = 255
	endlesshMinDelay   = 1 * time.Second
	endlesshMaxDelay   = 3 * time.Second
	endlesshWriteLimit = 5 * time.Second
)

const bannerAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:-_/()[]="

type protoState struct {
	rate    int
	ema     float64
	samples int
}

// Controller adaptively tunes slow-drip throughput (3-12 KB/s + jitter) toward >85% stream completion.
type Controller struct {
	mu     sync.RWMutex
	protos map[string]*protoState
}

// NewController creates a new adaptive slow-drip Controller.
func NewController() *Controller {
	return &Controller{
		protos: make(map[string]*protoState),
	}
}

func clampRate(rate int) int {
	if rate < MinRateBytesPerSec {
		return MinRateBytesPerSec
	}
	if rate > MaxRateBytesPerSec {
		return MaxRateBytesPerSec
	}
	return rate
}

// Report records a stream completion observation for proto and adapts its target rate.
func (c *Controller) Report(proto string, completed bool, ratio float64) {
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) {
		if completed {
			ratio = 1.0
		} else {
			ratio = 0.0
		}
	}
	if ratio < 0 {
		if completed {
			ratio = 1.0
		} else {
			ratio = 0.0
		}
	} else if ratio > 1 {
		ratio = 1.0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	s, ok := c.protos[proto]
	if !ok {
		s = &protoState{rate: DefaultRateBytesPerSec}
		c.protos[proto] = s
	}

	if s.samples == 0 {
		s.ema = ratio
	} else {
		s.ema = emaAlpha*ratio + (1-emaAlpha)*s.ema
	}
	s.samples++

	switch {
	case s.ema < completionLowThreshold:
		next := int(math.Round(float64(s.rate) * 1.15))
		if next <= s.rate {
			next = s.rate + 256
		}
		s.rate = clampRate(next)
	case s.ema > completionHighThreshold:
		next := int(math.Round(float64(s.rate) * 0.95))
		if next >= s.rate {
			next = s.rate - 128
		}
		s.rate = clampRate(next)
	}
}

// RateBytesPerSec returns the current adaptive slow-drip throughput for proto in bytes/sec.
func (c *Controller) RateBytesPerSec(proto string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if s, ok := c.protos[proto]; ok {
		return clampRate(s.rate)
	}
	return DefaultRateBytesPerSec
}

// DripWriter wraps w so writes are streamed in chunks with ±20% timing jitter
// according to RateBytesPerSec(proto). It invokes flush after each chunk (if non-nil)
// and stops returning context.DeadlineExceeded once maxDur has elapsed.
func (c *Controller) DripWriter(w io.Writer, flush func(), proto string, maxDur time.Duration) io.WriteCloser {
	dw := &dripWriter{
		ctrl:  c,
		w:     w,
		flush: flush,
		proto: proto,
		done:  make(chan struct{}),
	}
	if maxDur > 0 {
		dw.deadline = time.Now().Add(maxDur)
	}
	return dw
}

type dripWriter struct {
	ctrl      *Controller
	w         io.Writer
	flush     func()
	proto     string
	deadline  time.Time
	nextWrite time.Time

	mu     sync.Mutex
	closed bool
	done   chan struct{}
}

func (d *dripWriter) isClosed() bool {
	select {
	case <-d.done:
		return true
	default:
		return false
	}
}

func (d *dripWriter) waitUntil(target time.Time) error {
	now := time.Now()
	if !d.deadline.IsZero() && !now.Before(d.deadline) {
		return context.DeadlineExceeded
	}
	if !target.After(now) {
		return nil
	}
	if !d.deadline.IsZero() && target.After(d.deadline) {
		target = d.deadline
	}
	delay := time.Until(target)
	if delay <= 0 {
		if !d.deadline.IsZero() {
			return context.DeadlineExceeded
		}
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-d.done:
		return io.ErrClosedPipe
	case <-timer.C:
		if !d.deadline.IsZero() && !time.Now().Before(d.deadline) {
			return context.DeadlineExceeded
		}
		return nil
	}
}

func (d *dripWriter) Write(p []byte) (int, error) {
	if d.isClosed() {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for written < len(p) {
		if d.isClosed() {
			return written, io.ErrClosedPipe
		}
		if err := d.waitUntil(d.nextWrite); err != nil {
			return written, err
		}

		rate := d.ctrl.RateBytesPerSec(d.proto)
		chunkSize := rate / 8
		if chunkSize < 256 {
			chunkSize = 256
		}
		if chunkSize > 1024 {
			chunkSize = 1024
		}
		rem := len(p) - written
		if chunkSize > rem {
			chunkSize = rem
		}

		n, err := d.w.Write(p[written : written+chunkSize])
		written += n
		if d.flush != nil && n > 0 {
			d.flush()
		}
		if err != nil {
			return written, err
		}
		d.nextWrite = time.Now().Add(jitteredDelay(n, rate))
	}
	return written, nil
}

func (d *dripWriter) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		close(d.done)
	}
	return nil
}

func jitteredDelay(bytesWritten, rate int) time.Duration {
	if rate <= 0 {
		rate = DefaultRateBytesPerSec
	}
	base := float64(bytesWritten) / float64(rate) * float64(time.Second)
	// ±20% uniform jitter -> multiplier in [0.8, 1.2).
	jitter := 0.8 + rand.Float64()*0.4
	delay := time.Duration(base * jitter)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	return delay
}

// Endlessh sends random SSH pre-auth banner lines (never starting with "SSH-",
// max 255 bytes including CRLF) every 1-3 seconds until ctx is cancelled or a write fails.
func (c *Controller) Endlessh(ctx context.Context, conn net.Conn) {
	if conn == nil || ctx.Err() != nil {
		return
	}
	for {
		line := randomBannerLine()
		_ = conn.SetWriteDeadline(time.Now().Add(endlesshWriteLimit))
		if _, err := io.WriteString(conn, line); err != nil {
			return
		}

		span := endlesshMaxDelay - endlesshMinDelay
		delay := endlesshMinDelay + time.Duration(rand.Int64N(int64(span)+1))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func randomBannerLine() string {
	// Payload length in [1, 253] so total length with "\r\n" is <= 255 bytes.
	n := 8 + rand.IntN(endlesshMaxLineLen-2-8+1)
	if n > endlesshMaxLineLen-2 {
		n = endlesshMaxLineLen - 2
	}
	b := make([]byte, n+2)
	for i := 0; i < n; i++ {
		b[i] = bannerAlphabet[rand.IntN(len(bannerAlphabet))]
	}
	if strings.HasPrefix(string(b[:n]), "SSH-") {
		b[0] = 'X'
	}
	b[n] = '\r'
	b[n+1] = '\n'
	return string(b)
}
