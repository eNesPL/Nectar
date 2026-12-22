package ics

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	moduleName         = "ics"
	defaultModbusPort  = 5020
	defaultSNMPPort    = 1610
	defaultIdleTimeout = 60 * time.Second
	defaultMaxConnDur  = 5 * time.Minute
	snmpWriteTimeout   = 2 * time.Second
	snmpReadBufSize    = 4096
)

// Module implements an ICS/SCADA honeypot serving Modbus TCP (default 5020)
// and SNMP v1/v2c UDP (default 1610).
type Module struct {
	deps       *app.Deps
	mc         config.ModuleConfig
	modbusPort int
	snmpPort   int
	snmpEnable bool
	log        *slog.Logger

	addrMu     sync.RWMutex
	modbusAddr string
	snmpAddr   string
}

// New constructs an ICS (Modbus TCP + SNMP UDP) protocol module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	modbusPort := defaultModbusPort
	snmpPort := defaultSNMPPort
	snmpEnable := true

	switch {
	case len(mc.Ports) >= 2:
		if mc.Ports[0] > 0 {
			modbusPort = mc.Ports[0]
		}
		if mc.Ports[1] > 0 {
			snmpPort = mc.Ports[1]
		} else if mc.Ports[1] < 0 {
			snmpEnable = false
		}
	case len(mc.Ports) == 1:
		if mc.Ports[0] > 0 {
			modbusPort = mc.Ports[0]
		}
	case mc.Port > 0:
		modbusPort = mc.Port
	}

	var lg *slog.Logger
	if d != nil && d.Log != nil {
		lg = d.Log.With("module", moduleName)
	} else {
		lg = slog.Default().With("module", moduleName)
	}
	return &Module{
		deps:       d,
		mc:         mc,
		modbusPort: modbusPort,
		snmpPort:   snmpPort,
		snmpEnable: snmpEnable,
		log:        lg,
	}
}

// Name returns the module identifier.
func (m *Module) Name() string { return moduleName }

// ModbusAddr returns the bound Modbus TCP listener address once Start has bound it.
func (m *Module) ModbusAddr() string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	return m.modbusAddr
}

// SNMPAddr returns the bound SNMP UDP listener address once Start has bound it.
func (m *Module) SNMPAddr() string {
	m.addrMu.RLock()
	defer m.addrMu.RUnlock()
	return m.snmpAddr
}

func (m *Module) setModbusAddr(addr string) {
	m.addrMu.Lock()
	m.modbusAddr = addr
	m.addrMu.Unlock()
}

func (m *Module) setSNMPAddr(addr string) {
	m.addrMu.Lock()
	m.snmpAddr = addr
	m.addrMu.Unlock()
}

func (m *Module) listenAddrs() (modbusListen, snmpListen string) {
	bind := strings.TrimSpace(m.mc.Bind)
	if bind == "" {
		return fmt.Sprintf(":%d", m.modbusPort), fmt.Sprintf(":%d", m.snmpPort)
	}
	if host, portStr, err := net.SplitHostPort(bind); err == nil {
		if portStr == "0" {
			// Ephemeral port mode (e.g. "127.0.0.1:0" in tests): bind both to port 0 on host.
			ephem := net.JoinHostPort(host, "0")
			return ephem, ephem
		}
		return bind, net.JoinHostPort(host, strconv.Itoa(m.snmpPort))
	}
	return net.JoinHostPort(bind, strconv.Itoa(m.modbusPort)), net.JoinHostPort(bind, strconv.Itoa(m.snmpPort))
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

func (m *Module) hostname() string {
	if m.deps != nil && m.deps.Identity != nil && m.deps.Identity.Hostname != "" {
		return m.deps.Identity.Hostname
	}
	return "plc-m340-01"
}

func (m *Module) buildMIB() []mibEntry {
	var uptimeTicks uint32 = 8640000 // ~24h fallback in hundredths of a second
	if m.deps != nil && m.deps.Identity != nil && !m.deps.Identity.BootTime.IsZero() {
		d := time.Since(m.deps.Identity.BootTime)
		if d > 0 {
			uptimeTicks = uint32(d.Milliseconds() / 10)
		}
	}
	return []mibEntry{
		{
			oid:    "1.3.6.1.2.1.1.1.0", // sysDescr
			valTLV: encodeTLV(tagOctetString, []byte("Schneider Electric Modicon M340 BMX P34 2020 v3.20")),
		},
		{
			oid:    "1.3.6.1.2.1.1.2.0", // sysObjectID (Schneider Electric enterprise 3833)
			valTLV: encodeOID("1.3.6.1.4.1.3833.1.7.255.1"),
		},
		{
			oid:    "1.3.6.1.2.1.1.3.0", // sysUpTime
			valTLV: encodeTimeTicks(uptimeTicks),
		},
		{
			oid:    "1.3.6.1.2.1.1.4.0", // sysContact
			valTLV: encodeTLV(tagOctetString, []byte("scada-ops@corp.local")),
		},
		{
			oid:    "1.3.6.1.2.1.1.5.0", // sysName
			valTLV: encodeTLV(tagOctetString, []byte(m.hostname())),
		},
		{
			oid:    "1.3.6.1.2.1.1.6.0", // sysLocation
			valTLV: encodeTLV(tagOctetString, []byte("Substation-04 / Rack-B2")),
		},
	}
}

// Start binds both the Modbus TCP listener and (when enabled) the SNMP UDP socket,
// blocking until ctx is cancelled or a fatal bind error occurs.
func (m *Module) Start(ctx context.Context) error {
	modbusListen, snmpListen := m.listenAddrs()

	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", modbusListen)
	if err != nil {
		return fmt.Errorf("ics: modbus listen %s: %w", modbusListen, err)
	}
	m.setModbusAddr(rawLn.Addr().String())

	ln := rawLn
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(rawLn, false)
	}

	var pc net.PacketConn
	if m.snmpEnable {
		pc, err = lc.ListenPacket(ctx, "udp", snmpListen)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("ics: snmp listen %s: %w", snmpListen, err)
		}
		m.setSNMPAddr(pc.LocalAddr().String())
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			if pc != nil {
				_ = pc.Close()
			}
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	defer func() {
		close(stopDone)
		_ = ln.Close()
		if pc != nil {
			_ = pc.Close()
		}
		wg.Wait()
	}()

	if pc != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.serveSNMP(ctx, pc)
		}()
	}

	// Serve Modbus TCP in the calling goroutine.
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			m.serveModbusConn(ctx, c)
		}(conn)
	}
}

func (m *Module) serveModbusConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	telemetry.AddActiveConn("modbus", 1)
	defer telemetry.AddActiveConn("modbus", -1)

	ipStr, _ := extractRemoteIP(conn.RemoteAddr())
	var seeder *core.Seeder
	if m.deps != nil {
		seeder = m.deps.Seeder
	}
	plc := newPLCState(seeder)
	deadline := time.Now().Add(defaultMaxConnDur)

	hdr := make([]byte, mbapHeaderSize)
	for {
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		if now.After(deadline) {
			return
		}
		readDeadline := now.Add(defaultIdleTimeout)
		if readDeadline.After(deadline) {
			readDeadline = deadline
		}
		_ = conn.SetReadDeadline(readDeadline)

		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		length := binary.BigEndian.Uint16(hdr[4:6])
		if length < 2 || 6+int(length) > MaxModbusFrameBytes {
			return
		}
		// Remaining bytes after the 7-byte MBAP header = length - 1 (since UnitID is byte 6).
		remLen := int(length) - 1
		frameBytes := make([]byte, mbapHeaderSize+remLen)
		copy(frameBytes[:mbapHeaderSize], hdr)
		if _, err := io.ReadFull(conn, frameBytes[mbapHeaderSize:]); err != nil {
			return
		}

		req, err := ParseModbusFrame(frameBytes)
		if err != nil {
			return
		}

		resp := plc.handleFrame(req)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		sent, err := conn.Write(resp)
		if err != nil {
			return
		}

		m.recordModbusEvent(ipStr, req, sent)
	}
}

func (m *Module) recordModbusEvent(ipStr string, req ModbusFrame, sent int) {
	now := time.Now().UTC()
	var ipHash, campID string
	if m.deps != nil && m.deps.Seeder != nil {
		ipHash = m.deps.Seeder.IPHash(ipStr, now)
		campID = honeycreds.CampaignID(m.deps.Seeder, "modbus:"+ipStr)
	}

	m.emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "request",
		CampaignID:    campID,
		SrcIPHash:     ipHash,
		SrcIP:         ipStr,
		Protocol:      "modbus",
		Module:        moduleName,
		Persona:       m.persona(),
		BytesSent:     int64(sent),
		Fields: map[string]any{
			"unit_id":       req.UnitID,
			"function_code": req.FunctionCode,
			"function_name": modbusFCName(req.FunctionCode),
			"tx_id":         req.TransactionID,
		},
	})

	if isModbusWriteFC(req.FunctionCode) {
		telemetry.IncIntent("ics_write", "T0855")
		m.emit(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "intent",
			CampaignID:    campID,
			SrcIPHash:     ipHash,
			SrcIP:         ipStr,
			Protocol:      "modbus",
			Module:        moduleName,
			Persona:       m.persona(),
			BytesSent:     int64(sent),
			Fields: map[string]any{
				"intent":        "ics_write",
				"mitre":         "T0855",
				"unit_id":       req.UnitID,
				"function_code": req.FunctionCode,
				"function_name": modbusFCName(req.FunctionCode),
			},
		})
	}
}

func (m *Module) serveSNMP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, snmpReadBufSize)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		m.handleSNMPPacket(pc, remote, pkt)
	}
}

func (m *Module) handleSNMPPacket(pc net.PacketConn, remote net.Addr, pkt []byte) {
	ipStr, ip := extractRemoteIP(remote)
	if m.deps != nil && m.deps.Limits != nil {
		release, ok := m.deps.Limits.Acquire(ip, false)
		if !ok {
			telemetry.IncClientAbort("snmp", "rate_limit")
			return
		}
		defer release()
	}

	msg, err := ParseSNMPMessage(pkt)
	if err != nil {
		return
	}

	resp := buildSNMPGetResponse(msg, m.buildMIB())
	_ = pc.SetWriteDeadline(time.Now().Add(snmpWriteTimeout))
	sent, _ := pc.WriteTo(resp, remote)

	now := time.Now().UTC()
	var ipHash, campID string
	if m.deps != nil && m.deps.Seeder != nil {
		ipHash = m.deps.Seeder.IPHash(ipStr, now)
		campID = honeycreds.CampaignID(m.deps.Seeder, "snmp:"+ipStr)
	}

	oids := make([]string, 0, len(msg.VarBinds))
	for _, vb := range msg.VarBinds {
		oids = append(oids, vb.OID)
	}

	telemetry.IncAuthAttempt("snmp", communityClass(msg.Community), "accepted")
	m.emit(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "auth",
		CampaignID:    campID,
		SrcIPHash:     ipHash,
		SrcIP:         ipStr,
		Protocol:      "snmp",
		Module:        moduleName,
		Persona:       m.persona(),
		BytesSent:     int64(sent),
		Fields: map[string]any{
			"community":       msg.Community,
			"community_class": communityClass(msg.Community),
			"version":         msg.Version,
			"pdu_type":        snmpPDUTypeName(msg.PDUType),
			"oids":            oids,
		},
	})

	if msg.PDUType == PDUSetRequest {
		telemetry.IncIntent("ics_write", "T0855")
		m.emit(telemetry.Event{
			TS:            now,
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "intent",
			CampaignID:    campID,
			SrcIPHash:     ipHash,
			SrcIP:         ipStr,
			Protocol:      "snmp",
			Module:        moduleName,
			Persona:       m.persona(),
			BytesSent:     int64(sent),
			Fields: map[string]any{
				"intent":    "ics_write",
				"mitre":     "T0855",
				"community": msg.Community,
				"pdu_type":  snmpPDUTypeName(msg.PDUType),
				"oids":      oids,
			},
		})
	}
}

func (m *Module) emit(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

func extractRemoteIP(addr net.Addr) (string, net.IP) {
	if addr == nil {
		return "", nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP.String(), a.IP
	case *net.UDPAddr:
		return a.IP.String(), a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return addr.String(), net.ParseIP(addr.String())
		}
		return host, net.ParseIP(host)
	}
}
