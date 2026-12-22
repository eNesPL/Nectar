package honeytrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	defaultReadTimeout = 3 * time.Second
	maxCaptureBytes    = 4096
	maxTarpitDuration  = 30 * time.Second
)

// Module implements a Honeytrap-style catch-all TCP sink that captures initial
// payload bytes, emits a telemetry request event, and optionally tarpits the peer.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig

	mu            sync.RWMutex
	addrs         []string
	tarpitEnabled atomic.Bool
	sessionSeq    atomic.Int64
}

// New constructs a Honeytrap catch-all TCP sink module ("tcp_sink").
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	m := &Module{
		deps: d,
		mc:   mc,
	}
	m.tarpitEnabled.Store(true)
	return m
}

// Name returns the module identifier ("tcp_sink").
func (m *Module) Name() string { return "tcp_sink" }

// SetTarpitEnabled enables or disables the post-capture TCP tarpit (useful for fast tests).
func (m *Module) SetTarpitEnabled(enabled bool) {
	m.tarpitEnabled.Store(enabled)
}

// Addrs returns a snapshot of all bound listener addresses.
func (m *Module) Addrs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.addrs))
	copy(out, m.addrs)
	return out
}

func (m *Module) listenAddr(port int) string {
	bind := strings.TrimSpace(m.mc.Bind)
	if bind == "" {
		return fmt.Sprintf(":%d", port)
	}
	if host, _, err := net.SplitHostPort(bind); err == nil {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

func (m *Module) hashIP(ip string, now time.Time) string {
	if m.deps != nil && m.deps.Seeder != nil {
		return m.deps.Seeder.IPHash(ip, now)
	}
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:8])
}

func (m *Module) configuredPorts() []int {
	if len(m.mc.Ports) > 0 {
		return m.mc.Ports
	}
	if m.mc.Port > 0 {
		return []int{m.mc.Port}
	}
	return nil
}

// Start binds a TCP listener on every port in mc.Ports and serves connections until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	ports := m.configuredPorts()
	if len(ports) == 0 {
		<-ctx.Done()
		return nil
	}

	type boundListener struct {
		ln   net.Listener
		port int
	}

	lc := net.ListenConfig{}
	bound := make([]boundListener, 0, len(ports))
	addrs := make([]string, 0, len(ports))

	for _, p := range ports {
		addr := m.listenAddr(p)
		rawLn, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			for _, b := range bound {
				_ = b.ln.Close()
			}
			return fmt.Errorf("tcp_sink: listen %s: %w", addr, err)
		}

		actualPort := p
		if tcpAddr, ok := rawLn.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
			actualPort = tcpAddr.Port
		}
		addrs = append(addrs, rawLn.Addr().String())

		ln := rawLn
		if m.deps != nil && m.deps.Limits != nil {
			ln = m.deps.Limits.WrapListener(rawLn, false)
		}
		bound = append(bound, boundListener{ln: ln, port: actualPort})
	}

	m.mu.Lock()
	m.addrs = addrs
	m.mu.Unlock()

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			for _, b := range bound {
				_ = b.ln.Close()
			}
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	for _, b := range bound {
		bl := b
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := bl.ln.Accept()
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					m.ServeConn(ctx, c, bl.port)
				}(conn)
			}
		}()
	}

	<-ctx.Done()
	close(stopDone)
	for _, b := range bound {
		_ = b.ln.Close()
	}
	wg.Wait()
	return nil
}

// ServeConn handles a single incoming TCP connection on port:
// reads up to 4096 initial bytes within a short deadline, emits a telemetry "request"
// event with SHA-256 and hex/ASCII previews, and then optionally enters a lightweight tarpit.
func (m *Module) ServeConn(ctx context.Context, conn net.Conn, port int) {
	defer conn.Close()
	telemetry.AddActiveConn("tcp_sink", 1)
	defer telemetry.AddActiveConn("tcp_sink", -1)

	now := time.Now().UTC()
	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionSeq.Add(1)
	shortIP := ipHash
	if len(shortIP) > 8 {
		shortIP = shortIP[:8]
	}
	sessID := fmt.Sprintf("tcp_sink_%s_%d_%d", shortIP, now.Unix(), seq)
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, "tcp_sink:"+ipHash)
	}

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	buf := make([]byte, maxCaptureBytes)
	_ = conn.SetReadDeadline(time.Now().Add(defaultReadTimeout))
	n, _ := conn.Read(buf)
	payload := buf[:n]

	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	firstHex := hex.EncodeToString(payload)
	firstASCII := safeASCIIPreview(payload)

	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "request",
			CampaignID:    campID,
			SessionID:     sessID,
			SrcIPHash:     ipHash,
			SrcIP:         rawIP,
			Protocol:      "tcp_sink",
			Module:        "tcp_sink",
			Persona:       m.persona(),
			Fields: map[string]any{
				"dst_port":          port,
				"first_bytes_len":   len(payload),
				"first_bytes_hex":   firstHex,
				"first_bytes_ascii": firstASCII,
				"sha256":            shaHex,
			},
		})
	}

	if !m.tarpitEnabled.Load() || ctx.Err() != nil {
		return
	}

	tarpitCtx, cancel := context.WithTimeout(ctx, maxTarpitDuration)
	defer cancel()

	if m.deps != nil && m.deps.Tarpit != nil {
		m.deps.Tarpit.Endlessh(tarpitCtx, conn)
		return
	}
	fallbackTarpit(tarpitCtx, conn)
}

func fallbackTarpit(ctx context.Context, conn net.Conn) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(".\r\n")); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func safeASCIIPreview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 0x20 && c <= 0x7e {
			out[i] = c
		} else {
			out[i] = '.'
		}
	}
	return string(out)
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}
