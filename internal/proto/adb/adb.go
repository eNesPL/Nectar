package adb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/vfs"
)

const (
	defaultPort           = 5555
	defaultDeviceBanner   = "device::ro.product.name=edge_iot;ro.product.model=NV-Edge-400;ro.product.device=edge;"
	defaultMaxSessionDur  = 10 * time.Minute
	maxCastBytes          = 512 * 1024
	maxStoredCmdOutput    = 16 * 1024
	maxStreamsPerConn     = 64
	maxLineBufBytes       = 16 * 1024
	usdPerO200kToken      = 2.50 / 1_000_000.0
	defaultTerminalWidth  = 80
	defaultTerminalHeight = 24
)

// Module implements an AdbHoney honeypot emulating Android Debug Bridge on TCP/5555.
type Module struct {
	deps *app.Deps
	mc   config.ModuleConfig
	port int

	mu         sync.RWMutex
	addr       string
	sessionSeq atomic.Int64
}

// New constructs an ADB module implementing app.Module.
func New(d *app.Deps, mc config.ModuleConfig) app.Module {
	port := mc.Port
	if port <= 0 {
		port = defaultPort
	}
	return &Module{
		deps: d,
		mc:   mc,
		port: port,
	}
}

// Name returns the module identifier.
func (m *Module) Name() string { return "adb" }

// Addr returns the bound listener address in a thread-safe manner.
func (m *Module) Addr() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.addr
}

func (m *Module) setAddr(addr string) {
	m.mu.Lock()
	m.addr = addr
	m.mu.Unlock()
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

func (m *Module) maxSessionDuration() time.Duration {
	if m.deps != nil && m.deps.Cfg != nil && m.deps.Cfg.Limits.MaxConnectionDuration.SSH > 0 {
		return m.deps.Cfg.Limits.MaxConnectionDuration.SSH
	}
	return defaultMaxSessionDur
}

func (m *Module) persona() string {
	if m.deps != nil && m.deps.Cfg != nil {
		return m.deps.Cfg.Persona
	}
	return ""
}

// Start binds the TCP listener, wraps it with connection limits, and serves ADB connections
// until ctx is cancelled or a fatal listener error occurs.
func (m *Module) Start(ctx context.Context) error {
	lc := net.ListenConfig{}
	rawLn, err := lc.Listen(ctx, "tcp", m.listenAddr())
	if err != nil {
		return fmt.Errorf("adb: listen %s: %w", m.listenAddr(), err)
	}
	m.setAddr(rawLn.Addr().String())

	ln := rawLn
	if m.deps != nil && m.deps.Limits != nil {
		ln = m.deps.Limits.WrapListener(rawLn, false)
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopDone:
		}
	}()

	var wg sync.WaitGroup
	defer func() {
		close(stopDone)
		_ = ln.Close()
		wg.Wait()
	}()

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
			m.ServeConn(ctx, c)
		}(conn)
	}
}

type adbStream struct {
	localID  uint32
	remoteID uint32
	kind     string // "shell" or "sync"
	lineBuf  []byte
}

type adbSession struct {
	mu sync.Mutex

	id           string
	campSeed     string
	campaignID   string
	ipHash       string
	rawIP        string
	clientBanner string
	actorClass   string
	maxData      uint32
	connected    bool

	startedAt   time.Time
	lastCmdAt   time.Time
	vfs         *vfs.Session
	castBuf     bytes.Buffer
	castRec     *forensics.CastRecorder
	cmds        []forensics.CommandRecord
	totalTokens core.TokenCounts
	estUSD      float64
}

func (s *adbSession) ensureCastLocked() *forensics.CastRecorder {
	if s.castRec == nil {
		s.castRec = forensics.NewCastRecorder(&s.castBuf, defaultTerminalWidth, defaultTerminalHeight, "adb:edge_iot", maxCastBytes)
	}
	return s.castRec
}

// ServeConn handles a single incoming ADB TCP connection (exported for direct integration tests).
func (m *Module) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	telemetry.AddActiveConn("adb", 1)
	defer telemetry.AddActiveConn("adb", -1)

	now := time.Now().UTC()
	connCtx, cancel := context.WithTimeout(ctx, m.maxSessionDuration())
	defer cancel()

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-connCtx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	rawIP := extractRemoteIP(conn.RemoteAddr())
	ipHash := m.hashIP(rawIP, now)
	seq := m.sessionSeq.Add(1)
	shortIP := ipHash
	if len(shortIP) > 8 {
		shortIP = shortIP[:8]
	}
	sessID := fmt.Sprintf("adb_%s_%d_%d", shortIP, now.Unix(), seq)
	campSeed := "adb:" + ipHash
	campID := ""
	if m.deps != nil && m.deps.Seeder != nil {
		campID = honeycreds.CampaignID(m.deps.Seeder, campSeed)
	}

	if m.deps != nil && m.deps.Tracker != nil {
		m.deps.Tracker.Observe(ipHash, now)
	}

	sess := &adbSession{
		id:         sessID,
		campSeed:   campSeed,
		campaignID: campID,
		ipHash:     ipHash,
		rawIP:      rawIP,
		actorClass: "unknown",
		maxData:    DefaultMaxData,
		startedAt:  now,
		vfs: vfs.NewSession(m.deps, vfs.SessionInfo{
			SessionID:    sessID,
			CampaignID:   campID,
			CampaignSeed: campSeed,
			SrcIPHash:    ipHash,
			Username:     "root",
			Protocol:     "adb",
		}),
	}

	br := bufio.NewReaderSize(conn, 4096)
	streams := make(map[uint32]*adbStream)
	var nextLocalID uint32 = 1

	for {
		if connCtx.Err() != nil {
			break
		}

		pkt, err := ParsePacket(br)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				reason := "rst"
				if errors.Is(connCtx.Err(), context.DeadlineExceeded) {
					reason = "timeout"
				}
				telemetry.IncClientAbort("adb", reason)
			}
			break
		}

		switch pkt.Command {
		case CmdCNXN:
			sess.connected = true
			sess.clientBanner = strings.TrimRight(string(pkt.Data), "\x00")
			if pkt.Arg1 >= 1024 && pkt.Arg1 <= MaxPayloadBytes {
				sess.maxData = pkt.Arg1
			}
			telemetry.IncAuthAttempt("adb", "root", "accepted")
			m.emitEvent(telemetry.Event{
				TS:            time.Now().UTC(),
				SchemaVersion: telemetry.SchemaVersion,
				Type:          "auth",
				CampaignID:    sess.campaignID,
				SessionID:     sess.id,
				SrcIPHash:     sess.ipHash,
				SrcIP:         sess.rawIP,
				Protocol:      "adb",
				Module:        "adb",
				Persona:       m.persona(),
				ActorClass:    sess.actorClass,
				Fields: map[string]any{
					"auth_type":     "adb_cnxn",
					"client_banner": sess.clientBanner,
					"result":        "accepted",
				},
			})
			if err := WritePacket(conn, CmdCNXN, ProtocolVersion, sess.maxData, []byte(defaultDeviceBanner)); err != nil {
				goto done
			}

		case CmdOPEN:
			sess.connected = true
			remoteID := pkt.Arg0
			dest := strings.TrimRight(string(pkt.Data), "\x00")

			if strings.HasPrefix(dest, "shell:") {
				localID := nextLocalID
				nextLocalID++

				cmd := strings.TrimSpace(strings.TrimPrefix(dest, "shell:"))
				if cmd != "" {
					// One-shot shell:<cmd> execution: OKAY -> WRTE(output) -> CLSE.
					if err := WritePacket(conn, CmdOKAY, localID, remoteID, nil); err != nil {
						goto done
					}
					res := m.execAndRecord(sess, cmd)
					if res.Output != "" {
						if err := m.writeChunked(conn, localID, remoteID, sess.maxData, []byte(res.Output)); err != nil {
							goto done
						}
					}
					if err := WritePacket(conn, CmdCLSE, localID, remoteID, nil); err != nil {
						goto done
					}
				} else {
					// Interactive shell: stream.
					if len(streams) >= maxStreamsPerConn {
						_ = WritePacket(conn, CmdCLSE, 0, remoteID, nil)
						continue
					}
					streams[localID] = &adbStream{
						localID:  localID,
						remoteID: remoteID,
						kind:     "shell",
					}
					if err := WritePacket(conn, CmdOKAY, localID, remoteID, nil); err != nil {
						goto done
					}
					prompt := sess.vfs.Prompt()
					sess.mu.Lock()
					_ = sess.ensureCastLocked().Output(prompt)
					sess.mu.Unlock()
					if err := m.writeChunked(conn, localID, remoteID, sess.maxData, []byte(prompt)); err != nil {
						goto done
					}
				}
			} else if dest == "sync:" || strings.HasPrefix(dest, "sync:") {
				if len(streams) >= maxStreamsPerConn {
					_ = WritePacket(conn, CmdCLSE, 0, remoteID, nil)
					continue
				}
				localID := nextLocalID
				nextLocalID++
				streams[localID] = &adbStream{
					localID:  localID,
					remoteID: remoteID,
					kind:     "sync",
				}
				m.recordSyncAttempt(sess, "sync_open", dest, 0)
				if err := WritePacket(conn, CmdOKAY, localID, remoteID, nil); err != nil {
					goto done
				}
			} else {
				// Unsupported destination -> CLSE.
				if err := WritePacket(conn, CmdCLSE, 0, remoteID, nil); err != nil {
					goto done
				}
			}

		case CmdWRTE:
			remoteID := pkt.Arg0
			localID := pkt.Arg1

			st, ok := streams[localID]
			if !ok {
				if err := WritePacket(conn, CmdCLSE, localID, remoteID, nil); err != nil {
					goto done
				}
				continue
			}

			// Acknowledge WRTE with OKAY.
			if err := WritePacket(conn, CmdOKAY, localID, remoteID, nil); err != nil {
				goto done
			}

			switch st.kind {
			case "shell":
				if err := m.handleShellWrite(conn, sess, st, pkt.Data, streams); err != nil {
					goto done
				}
			case "sync":
				if err := m.handleSyncWrite(conn, sess, st, pkt.Data, streams); err != nil {
					goto done
				}
			}

		case CmdOKAY:
			// Client acknowledgement; nothing to send.

		case CmdCLSE:
			remoteID := pkt.Arg0
			localID := pkt.Arg1
			if st, ok := streams[localID]; ok {
				if st.kind == "shell" && len(bytes.TrimSpace(st.lineBuf)) > 0 {
					_ = m.execAndRecord(sess, string(bytes.TrimSpace(st.lineBuf)))
					st.lineBuf = nil
				}
				delete(streams, localID)
				_ = WritePacket(conn, CmdCLSE, localID, remoteID, nil)
			}

		case CmdAUTH:
			// Accept any AUTH by immediately returning CNXN banner.
			sess.connected = true
			if err := WritePacket(conn, CmdCNXN, ProtocolVersion, sess.maxData, []byte(defaultDeviceBanner)); err != nil {
				goto done
			}
		}
	}

done:
	m.finalizeSession(sess, time.Now().UTC())
}

func (m *Module) handleShellWrite(conn net.Conn, sess *adbSession, st *adbStream, data []byte, streams map[uint32]*adbStream) error {
	for _, b := range data {
		if b == '\r' || b == '\n' {
			cmd := strings.TrimSpace(string(st.lineBuf))
			st.lineBuf = st.lineBuf[:0]
			if cmd == "" {
				continue
			}
			res := m.execAndRecord(sess, cmd)
			if res.Output != "" {
				if err := m.writeChunked(conn, st.localID, st.remoteID, sess.maxData, []byte(res.Output)); err != nil {
					return err
				}
			}
			if res.Exit {
				delete(streams, st.localID)
				return WritePacket(conn, CmdCLSE, st.localID, st.remoteID, nil)
			}
			prompt := sess.vfs.Prompt()
			sess.mu.Lock()
			_ = sess.ensureCastLocked().Output(prompt)
			sess.mu.Unlock()
			if err := m.writeChunked(conn, st.localID, st.remoteID, sess.maxData, []byte(prompt)); err != nil {
				return err
			}
			continue
		}
		if b == 0x04 && len(st.lineBuf) == 0 {
			delete(streams, st.localID)
			return WritePacket(conn, CmdCLSE, st.localID, st.remoteID, nil)
		}
		if len(st.lineBuf) < maxLineBufBytes {
			st.lineBuf = append(st.lineBuf, b)
		}
	}
	return nil
}

func (m *Module) handleSyncWrite(conn net.Conn, sess *adbSession, st *adbStream, data []byte, streams map[uint32]*adbStream) error {
	if len(data) < 4 {
		return nil
	}
	syncCmd := string(data[:4])
	var target string
	if len(data) >= 8 {
		n := binary.LittleEndian.Uint32(data[4:8])
		if uint64(n) <= uint64(len(data)-8) && n <= 1024 {
			target = string(data[8 : 8+n])
		}
	}

	switch syncCmd {
	case "SEND":
		m.recordSyncAttempt(sess, "sync_upload", target, len(data))
	case "RECV":
		m.recordSyncAttempt(sess, "sync_download", target, len(data))
		// Respond with FAIL so client exits cleanly without hanging.
		msg := "permission denied"
		resp := make([]byte, 8+len(msg))
		copy(resp[0:4], "FAIL")
		binary.LittleEndian.PutUint32(resp[4:8], uint32(len(msg)))
		copy(resp[8:], msg)
		return WritePacket(conn, CmdWRTE, st.localID, st.remoteID, resp)
	case "STAT":
		m.recordSyncAttempt(sess, "sync_stat", target, len(data))
		resp := make([]byte, 16)
		copy(resp[0:4], "STAT")
		return WritePacket(conn, CmdWRTE, st.localID, st.remoteID, resp)
	case "DONE":
		m.recordSyncAttempt(sess, "sync_upload_done", target, len(data))
		resp := make([]byte, 8)
		copy(resp[0:4], "OKAY")
		return WritePacket(conn, CmdWRTE, st.localID, st.remoteID, resp)
	case "QUIT":
		delete(streams, st.localID)
		return WritePacket(conn, CmdCLSE, st.localID, st.remoteID, nil)
	default:
		m.recordSyncAttempt(sess, "sync_data", syncCmd, len(data))
	}
	return nil
}

func (m *Module) recordSyncAttempt(sess *adbSession, action, target string, size int) {
	now := time.Now().UTC()
	cmdDesc := fmt.Sprintf("adb %s %s", action, target)
	cmdDesc = strings.TrimSpace(cmdDesc)

	sess.mu.Lock()
	_ = sess.ensureCastLocked().Input(cmdDesc + "\n")
	sess.cmds = append(sess.cmds, forensics.CommandRecord{
		TS:      now,
		Command: cmdDesc,
		Intents: []forensics.Intent{
			{
				Name:     "download_attempt",
				Category: "download",
				MITRE:    "T1105",
				Evidence: cmdDesc,
			},
		},
	})
	campID := sess.campaignID
	actorClass := sess.actorClass
	sess.mu.Unlock()

	telemetry.IncIntent("download_attempt", "T1105")
	m.emitEvent(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "command",
		CampaignID:    campID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "adb",
		Module:        "adb",
		Persona:       m.persona(),
		ActorClass:    actorClass,
		Fields: map[string]any{
			"cmd":         cmdDesc,
			"sync_action": action,
			"sync_target": target,
			"sync_bytes":  size,
			"category":    "download",
		},
	})
}

func (m *Module) writeChunked(conn net.Conn, localID, remoteID, maxData uint32, payload []byte) error {
	if maxData == 0 || maxData > MaxPayloadBytes {
		maxData = DefaultMaxData
	}
	for len(payload) > 0 {
		n := int(maxData)
		if n > len(payload) {
			n = len(payload)
		}
		if err := WritePacket(conn, CmdWRTE, localID, remoteID, payload[:n]); err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

func (m *Module) execAndRecord(sess *adbSession, cmd string) vfs.ExecResult {
	now := time.Now().UTC()

	sess.mu.Lock()
	var think time.Duration
	if !sess.lastCmdAt.IsZero() {
		think = now.Sub(sess.lastCmdAt)
		if think < 0 {
			think = 0
		}
	}
	sess.lastCmdAt = now
	rec := sess.ensureCastLocked()
	_ = rec.Input(cmd + "\n")
	sess.mu.Unlock()

	if think > 0 {
		telemetry.ObserveThinkTime("adb", think.Seconds())
	}
	if m.deps != nil && m.deps.Tracker != nil {
		m.deps.Tracker.Observe(sess.ipHash, now)
	}

	intents, _ := forensics.Analyze(cmd)
	cat := forensics.Category(intents)
	telemetry.IncSSHCommand(cat)
	for _, it := range intents {
		telemetry.IncIntent(it.Name, it.MITRE)
	}

	res := sess.vfs.Exec(cmd)
	usd := float64(res.Tokens.O200k) * usdPerO200kToken

	sess.mu.Lock()
	if res.Output != "" {
		_ = sess.ensureCastLocked().Output(res.Output)
	}
	sess.totalTokens.Add(res.Tokens)
	sess.estUSD += usd
	sess.cmds = append(sess.cmds, forensics.CommandRecord{
		TS:          now,
		Command:     cmd,
		Output:      truncateStr(res.Output, maxStoredCmdOutput),
		ThinkTimeMs: think.Milliseconds(),
		Tokens:      res.Tokens,
		Intents:     intents,
	})
	campID := sess.campaignID
	actorClass := sess.actorClass
	sess.mu.Unlock()

	if res.Tokens.O200k > 0 {
		telemetry.IncTokensBurned("adb", "o200k", actorClass, res.Tokens.O200k)
		telemetry.AddEstimatedUSD("mini", usd)
	}
	if res.Tokens.Claude > 0 {
		telemetry.IncTokensBurned("adb", "claude", actorClass, res.Tokens.Claude)
	}
	if res.Tokens.SP > 0 {
		telemetry.IncTokensBurned("adb", "sp", actorClass, res.Tokens.SP)
	}

	intentNames := make([]string, 0, len(intents))
	mitreTags := make([]string, 0, len(intents))
	for _, it := range intents {
		if it.Name != "" {
			intentNames = append(intentNames, it.Name)
		}
		if it.MITRE != "" {
			mitreTags = append(mitreTags, it.MITRE)
		}
	}
	cmdFields := map[string]any{
		"cmd":            cmd,
		"command":        cmd,
		"category":       cat,
		"output_bytes":   len(res.Output),
		"output_preview": truncateStr(res.Output, 512),
	}
	if len(intentNames) > 0 {
		cmdFields["intents"] = intentNames
	}
	if len(mitreTags) > 0 {
		cmdFields["mitre"] = mitreTags
	}

	m.emitEvent(telemetry.Event{
		TS:            now,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "command",
		CampaignID:    campID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "adb",
		Module:        "adb",
		Persona:       m.persona(),
		ThinkTimeMs:   think.Milliseconds(),
		BytesSent:     int64(len(res.Output)),
		Tokens:        res.Tokens,
		Estimated:     true,
		ActorClass:    actorClass,
		Fields:        cmdFields,
	})

	return res
}

func (m *Module) finalizeSession(sess *adbSession, endedAt time.Time) {
	sess.mu.Lock()
	rec := sess.ensureCastLocked()
	_ = rec.Close()
	castBytes := append([]byte(nil), sess.castBuf.Bytes()...)

	cmds := make([]forensics.CommandRecord, len(sess.cmds))
	copy(cmds, sess.cmds)
	totalTokens := sess.totalTokens
	estUSD := sess.estUSD
	campID := sess.campaignID
	actorClass := sess.actorClass
	connected := sess.connected
	startedAt := sess.startedAt
	clientBanner := sess.clientBanner
	sess.mu.Unlock()

	if !connected && len(cmds) == 0 {
		return
	}

	if actorClass == "" || actorClass == "unknown" {
		actorClass = classify.Classify(classify.Signals{
			ThinkTime:     avgThinkDuration(cmds),
			RequestCount:  len(cmds),
			HasShellInput: len(cmds) > 0,
		})
	}

	rep := forensics.BuildReport(forensics.SessionInput{
		SessionID:   sess.id,
		CampaignID:  campID,
		Protocol:    "adb",
		SrcIPHash:   sess.ipHash,
		Username:    "root",
		AuthType:    "adb_open",
		ActorClass:  actorClass,
		StartedAt:   startedAt,
		EndedAt:     endedAt,
		Commands:    cmds,
		TotalTokens: totalTokens,
		EstUSD:      estUSD,
	})

	intentsJSON, _ := json.Marshal(rep.Intents)
	mitreJSON, _ := json.Marshal(rep.MITRETags)
	iocsJSON, _ := json.Marshal(rep.IOCs)
	commandsJSON, _ := json.Marshal(rep.Commands)

	if m.deps != nil && m.deps.Store != nil {
		_ = m.deps.Store.SaveShellSession(telemetry.ShellSession{
			SessionID:    sess.id,
			CampaignID:   campID,
			Protocol:     "adb",
			Username:     "root",
			AuthType:     "adb_open",
			StartedAt:    startedAt,
			EndedAt:      endedAt,
			IntentsJSON:  intentsJSON,
			MitreJSON:    mitreJSON,
			IOCsJSON:     iocsJSON,
			CommandsJSON: commandsJSON,
			SummaryText:  rep.ExecutiveSummary,
			Cast:         castBytes,
		})
		if campID != "" {
			_ = m.deps.Store.LinkCampaign(campID, "adb", actorClass, endedAt)
		}
	}

	m.emitEvent(telemetry.Event{
		TS:            endedAt,
		SchemaVersion: telemetry.SchemaVersion,
		Type:          "session_end",
		CampaignID:    campID,
		SessionID:     sess.id,
		SrcIPHash:     sess.ipHash,
		SrcIP:         sess.rawIP,
		Protocol:      "adb",
		Module:        "adb",
		Persona:       m.persona(),
		Tokens:        totalTokens,
		Estimated:     true,
		ActorClass:    actorClass,
		Fields: map[string]any{
			"duration_ms":   endedAt.Sub(startedAt).Milliseconds(),
			"commands":      len(cmds),
			"client_banner": clientBanner,
		},
	})
}

func (m *Module) emitEvent(ev telemetry.Event) {
	if m.deps != nil && m.deps.Sink != nil {
		m.deps.Sink.Emit(ev)
	}
}

func (m *Module) hashIP(ip string, now time.Time) string {
	if m.deps != nil && m.deps.Seeder != nil {
		return m.deps.Seeder.IPHash(ip, now)
	}
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:8])
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		return host
	}
	return addr.String()
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func avgThinkDuration(cmds []forensics.CommandRecord) time.Duration {
	var sum int64
	var count int64
	for _, c := range cmds {
		if c.ThinkTimeMs > 0 {
			sum += c.ThinkTimeMs
			count++
		}
	}
	if count == 0 {
		return 0
	}
	return time.Duration(sum/count) * time.Millisecond
}
