package limits

import "net"

// Config controls per-IP, per-/24, global, and long-stream concurrency limits.
type Config struct {
	MaxConnPerIP       int
	MaxConnPerSubnet24 int
	GlobalMaxConn      int
	MaxLongStreams     int
}

// Limiter enforces anti-Self-DoS connection limits.
type Limiter struct{}

func New(cfg Config) *Limiter                                  { panic("TODO") }
func (l *Limiter) Acquire(ip net.IP, long bool) (func(), bool) { panic("TODO") }
func (l *Limiter) WrapListener(ln net.Listener, long bool) net.Listener {
	panic("TODO")
}
