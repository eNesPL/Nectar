package limits

import (
	"net"
	"net/netip"
	"sync"
)

// Config controls per-IP, per-/24 (or /64 for IPv6), global, and long-stream concurrency limits.
// Values <= 0 disable the corresponding limit.
type Config struct {
	MaxConnPerIP       int
	MaxConnPerSubnet24 int
	GlobalMaxConn      int
	MaxLongStreams     int
}

// Limiter enforces anti-Self-DoS connection limits.
type Limiter struct {
	cfg Config

	mu        sync.Mutex
	global    int
	longCount int
	perIP     map[netip.Addr]int
	perSubnet map[netip.Prefix]int
}

// New creates a new thread-safe Limiter with the supplied configuration.
func New(cfg Config) *Limiter {
	return &Limiter{
		cfg:       cfg,
		perIP:     make(map[netip.Addr]int),
		perSubnet: make(map[netip.Prefix]int),
	}
}

func normalizeIP(ip net.IP) (addr netip.Addr, prefix netip.Prefix, ok bool) {
	if len(ip) == 0 {
		return netip.Addr{}, netip.Prefix{}, false
	}
	a, valid := netip.AddrFromSlice(ip)
	if !valid {
		return netip.Addr{}, netip.Prefix{}, false
	}
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = 24
	}
	return a, netip.PrefixFrom(a, bits).Masked(), true
}

// Acquire atomically checks and reserves connection slots for ip.
// The returned release function is idempotent and must be called when the connection closes.
func (l *Limiter) Acquire(ip net.IP, long bool) (func(), bool) {
	addr, prefix, hasIP := normalizeIP(ip)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.cfg.GlobalMaxConn > 0 && l.global >= l.cfg.GlobalMaxConn {
		return nil, false
	}
	if long && l.cfg.MaxLongStreams > 0 && l.longCount >= l.cfg.MaxLongStreams {
		return nil, false
	}
	if hasIP {
		if l.cfg.MaxConnPerIP > 0 && l.perIP[addr] >= l.cfg.MaxConnPerIP {
			return nil, false
		}
		if l.cfg.MaxConnPerSubnet24 > 0 && l.perSubnet[prefix] >= l.cfg.MaxConnPerSubnet24 {
			return nil, false
		}
	}

	l.global++
	if long {
		l.longCount++
	}
	if hasIP {
		l.perIP[addr]++
		l.perSubnet[prefix]++
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.global--
			if long {
				l.longCount--
			}
			if hasIP {
				if l.perIP[addr] <= 1 {
					delete(l.perIP, addr)
				} else {
					l.perIP[addr]--
				}
				if l.perSubnet[prefix] <= 1 {
					delete(l.perSubnet, prefix)
				} else {
					l.perSubnet[prefix]--
				}
			}
		})
	}
	return release, true
}

// WrapListener wraps ln so accepted connections acquire a slot before being returned.
// Rejected connections are closed immediately and Accept continues waiting.
func (l *Limiter) WrapListener(ln net.Listener, long bool) net.Listener {
	return &limitListener{
		Listener: ln,
		limiter:  l,
		long:     long,
	}
}

type limitListener struct {
	net.Listener
	limiter *Limiter
	long    bool
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := extractIP(conn.RemoteAddr())
		release, ok := l.limiter.Acquire(ip, l.long)
		if !ok {
			_ = conn.Close()
			continue
		}
		return &limitConn{
			Conn:    conn,
			release: release,
		}, nil
	}
}

func extractIP(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	case *net.IPAddr:
		return a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return net.ParseIP(addr.String())
		}
		return net.ParseIP(host)
	}
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	if c.release != nil {
		c.release()
	}
	return c.Conn.Close()
}

// Unwrap exposes the underlying connection for helpers such as tlsfp.FromConn.
func (c *limitConn) Unwrap() net.Conn {
	return c.Conn
}
