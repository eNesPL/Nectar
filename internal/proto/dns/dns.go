package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	moduleName         = "dns"
	defaultPort        = 5353
	readBufSize        = 1024
	writeTimeout       = 2 * time.Second
	exfilLabelMinLen   = 24
	exfilEntropyThresh = 3.2
	exfilSubdomainMin  = 4
)

// Module implements a self-contained DNS Canary & Exfiltration Trap (default 5353/udp).
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int
	log  *slog.Logger

	addrMu sync.RWMutex
	addr   string
}

// New constructs a DNS Canary & Exfiltration Trap module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 && len(mc.Ports) > 0 && mc.Ports[0] > 0 {
		port = mc.Ports[0]
	}
	if port <= 0 {
		port = defaultPort
	}
	var lg *slog.Logger
	if d != nil && d.Log != nil {
		lg = d.Log.With("module", moduleName)
	} else {
		lg = slog.Default().With("module", moduleName)
	}
	return &Module{
		deps: d,
		mc:   mc,
		port: port,
		log:  lg,
	}
}

// Name returns the module identifier.
func (m *Module) Name() string { return moduleName }

// Addr returns the bound UDP listener address once Start has bound it.
func (m *Module) Addr() string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	return m.addr
}

func (m *Module) setAddr(addr string) {
	m.addrMu.Lock()
	m.addr = addr
	m.addrMu.Unlock()
}

func (m *Module) listenAddr() string {
	bind := strings.TrimSpace(m.mc.Bind)
	if bind == "" {
		return fmt.Sprintf(":%d", m.port)
	}
	if _, _, err := net.SplitHostPort(bind); err == nil {
		return bind
	}
	return net.JoinHostPort(bind, strconv.Itoa(m.port))
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

// Start binds the UDP socket and serves DNS queries until ctx is cancelled.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(ctx, "udp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("dns: listen %s: %w", m.listenAddr(), err)
	}
	m.setAddr(pc.LocalAddr().String())

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-stopDone:
		}
	}()

	defer func() {
		close(stopDone)
		_ = pc.Close()
	}()

	buf := make([]byte, readBufSize)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if n <= 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		m.handlePacket(pc, remote, pkt)
	}
}

func (m *Module) handlePacket(pc net.PacketConn, remote net.Addr, pkt []byte) {
	ipStr, ip := extractRemoteIP(remote)
	if m.deps != nil && m.deps.Limits != nil {
		release, ok := m.deps.Limits.Acquire(ip, false)
		if !ok {
			telemetry.IncClientAbort(moduleName, "rate_limit")
			return
		}
		defer release()
	}

	q, err := ParseQuery(pkt)
	if err != nil {
		// Silently ignore malformed/oversized packets to prevent amplification.
		return
	}

	var resp []byte
	switch q.QType {
	case TypeANY:
		// Anti-amplification: reject ANY (255) with minimal 12-byte REFUSED response.
		resp = buildMinimalResponse(q, RCodeRefused)
	case TypeA:
		resp = buildAResponse(pkt, q)
	default:
		resp = buildNXDomainResponse(pkt, q)
	}

	_ = pc.SetWriteDeadline(time.Now().Add(writeTimeout))
	sent, _ := pc.WriteTo(resp, remote)

	now := time.Now().UTC()
	var ipHash, campID string
	if m.deps != nil && m.deps.Seeder != nil {
		ipHash = m.deps.Seeder.IPHash(ipStr, now)
		campID = honeycreds.CampaignID(m.deps.Seeder, "dns:"+ipStr)
	}

	qtype := qtypeName(q.QType)
	m.emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "request",
		CampaignID:    campID,
		SrcIPHash:     ipHash,
		SrcIP:         ipStr,
		Protocol:      moduleName,
		Module:        moduleName,
		Persona:       m.persona(),
		BytesSent:     int64(sent),
		Fields: map[string]any{
			"qname": q.QName,
			"qtype": qtype,
		},
	})

	if token, isCanary := detectCanary(q); isCanary {
		telemetry.IncCanaryHit("dns_canary")
		m.emit(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "canary",
			CampaignID:    campID,
			SrcIPHash:     ipHash,
			SrcIP:         ipStr,
			Protocol:      moduleName,
			Module:        moduleName,
			Persona:       m.persona(),
			Canary:        "dns_canary",
			BytesSent:     int64(sent),
			Fields: map[string]any{
				"qname": q.QName,
				"qtype": qtype,
				"token": token,
			},
		})
	}

	if reason, isExfil := detectExfiltration(q); isExfil {
		telemetry.IncIntent("dns_exfiltration", "T1048.003")
		m.emit(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "intent",
			CampaignID:    campID,
			SrcIPHash:     ipHash,
			SrcIP:         ipStr,
			Protocol:      moduleName,
			Module:        moduleName,
			Persona:       m.persona(),
			BytesSent:     int64(sent),
			Fields: map[string]any{
				"intent": "dns_exfiltration",
				"mitre":  "T1048.003",
				"qname":  q.QName,
				"qtype":  qtype,
				"reason": reason,
			},
		})
	}
}

func (m *Module) emit(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

// detectCanary checks whether qname triggers a DNS canarytoken hit:
// qname contains ".canary." or starts with "tok-" or "cnry-".
func detectCanary(q Query) (token string, ok bool) {
	if q.QName == "" {
		return "", false
	}
	if strings.HasPrefix(q.QName, "tok-") || strings.HasPrefix(q.QName, "cnry-") {
		if len(q.Labels) > 0 {
			return q.Labels[0], true
		}
		return q.QName, true
	}
	if strings.Contains(q.QName, ".canary.") {
		for i, lbl := range q.Labels {
			if lbl == "canary" && i > 0 {
				return q.Labels[i-1], true
			}
		}
		if len(q.Labels) > 0 {
			return q.Labels[0], true
		}
		return q.QName, true
	}
	return "", false
}

// detectExfiltration checks for DNS tunneling / exfiltration patterns:
// 1. Any label of length >= 24 with high entropy (>= 3.2), hex, or base32 encoding.
// 2. >= 4 suspicious subdomain labels.
func detectExfiltration(q Query) (reason string, ok bool) {
	for _, lbl := range q.Labels {
		if len(lbl) >= exfilLabelMinLen {
			if isHex(lbl) {
				return "long_hex_label", true
			}
			if isBase32(lbl) {
				return "long_base32_label", true
			}
			if shannonEntropy(lbl) >= exfilEntropyThresh {
				return "high_entropy_label", true
			}
		}
	}

	// Count suspicious subdomain labels (exclude apex domain's last 2 labels when present).
	subLimit := len(q.Labels)
	if subLimit > 2 {
		subLimit -= 2
	}
	suspicious := 0
	for i := 0; i < subLimit; i++ {
		lbl := q.Labels[i]
		if isSuspiciousSubdomain(lbl) {
			suspicious++
		}
	}
	if suspicious >= exfilSubdomainMin {
		return "many_suspicious_subdomains", true
	}
	return "", false
}

func isSuspiciousSubdomain(lbl string) bool {
	if len(lbl) < 6 {
		return false
	}
	if isHex(lbl) || isBase32(lbl) {
		return true
	}
	return shannonEntropy(lbl) >= 3.0
}

func isHex(s string) bool {
	if len(s) < 8 {
		return false
	}
	hasDigit := false
	hasHexAlpha := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'a' && c <= 'f':
			hasHexAlpha = true
		default:
			return false
		}
	}
	return hasDigit && hasHexAlpha
}

func isBase32(s string) bool {
	if len(s) < 8 {
		return false
	}
	hasLetter := false
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLetter = true
		case c >= '2' && c <= '7':
			hasDigit = true
		case c == '=':
			// padding allowed at end
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func extractRemoteIP(addr net.Addr) (string, net.IP) {
	if addr == nil {
		return "", nil
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.IP.String(), a.IP
	case *net.TCPAddr:
		return a.IP.String(), a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return addr.String(), net.ParseIP(addr.String())
		}
		return host, net.ParseIP(host)
	}
}
