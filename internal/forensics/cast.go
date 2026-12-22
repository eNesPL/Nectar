package forensics

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

type castHeader struct {
	Version   int    `json:"version"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Timestamp int64  `json:"timestamp"`
	Title     string `json:"title,omitempty"`
}

// CastRecorder writes asciicast v2 session recordings in a thread-safe manner
// with a hard byte limit.
type CastRecorder struct {
	mu            sync.Mutex
	w             io.Writer
	header        castHeader
	headerWritten bool
	start         time.Time
	maxBytes      int
	written       int
	truncated     bool
	closed        bool
}

// NewCastRecorder creates a new asciicast v2 recorder writing to w.
// If maxBytes > 0, recording silently stops appending once the limit would be exceeded,
// preserving valid JSONL output and setting Truncated() to true.
func NewCastRecorder(w io.Writer, width, height int, title string, maxBytes int) *CastRecorder {
	if width <= 0 {
		width = 80
	}
	if height <= 0 {
		height = 24
	}
	now := time.Now().UTC()
	return &CastRecorder{
		w: w,
		header: castHeader{
			Version:   2,
			Width:     width,
			Height:    height,
			Timestamp: now.Unix(),
			Title:     title,
		},
		start:    now,
		maxBytes: maxBytes,
	}
}

// Output records terminal output data ("o") in asciicast v2 format.
func (c *CastRecorder) Output(data string) error {
	return c.writeEvent("o", data)
}

// Input records terminal input data ("i") in asciicast v2 format.
func (c *CastRecorder) Input(data string) error {
	return c.writeEvent("i", data)
}

// Close ensures the asciicast header has been written and prevents further writes.
func (c *CastRecorder) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	err := c.ensureHeaderLocked()
	c.closed = true
	return err
}

// Truncated reports whether writing stopped due to reaching maxBytes.
func (c *CastRecorder) Truncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}

// BytesWritten returns the total number of bytes written to the underlying writer.
func (c *CastRecorder) BytesWritten() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written
}

func (c *CastRecorder) ensureHeaderLocked() error {
	if c.headerWritten || c.w == nil {
		return nil
	}
	b, err := json.Marshal(c.header)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if c.maxBytes > 0 && c.written+len(b) > c.maxBytes {
		c.truncated = true
		return nil
	}
	n, err := c.w.Write(b)
	c.written += n
	if err != nil {
		return err
	}
	c.headerWritten = true
	return nil
}

func (c *CastRecorder) writeEvent(kind, data string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.truncated || c.w == nil {
		return nil
	}
	if err := c.ensureHeaderLocked(); err != nil {
		return err
	}
	if c.truncated {
		return nil
	}
	elapsed := time.Since(c.start).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	ev := [3]any{elapsed, kind, data}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if c.maxBytes > 0 && c.written+len(b) > c.maxBytes {
		c.truncated = true
		return nil
	}
	n, err := c.w.Write(b)
	c.written += n
	return err
}
