package sshproto

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/forensics"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/vfs"
)

type execPayload struct {
	Command string
}

type ptyReqPayload struct {
	Term     string
	Width    uint32
	Height   uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type windowChangePayload struct {
	Width    uint32
	Height   uint32
	WidthPx  uint32
	HeightPx uint32
}

func (m *Module) handleSessionChannel(ctx context.Context, sess *sshSession, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()

	var shellWG sync.WaitGroup
	shellStarted := false

	for req := range requests {
		switch req.Type {
		case "pty-req":
			var p ptyReqPayload
			if err := ssh.Unmarshal(req.Payload, &p); err == nil {
				sess.mu.Lock()
				sess.ptyReq = true
				if p.Term != "" {
					sess.termType = telemetry.TruncateValue(p.Term, 64)
				}
				if p.Width > 0 && p.Width <= 1000 {
					sess.termWidth = int(p.Width)
				}
				if p.Height > 0 && p.Height <= 1000 {
					sess.termHeight = int(p.Height)
				}
				sess.mu.Unlock()
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "window-change":
			var w windowChangePayload
			if err := ssh.Unmarshal(req.Payload, &w); err == nil {
				sess.mu.Lock()
				if w.Width > 0 && w.Width <= 1000 {
					sess.termWidth = int(w.Width)
				}
				if w.Height > 0 && w.Height <= 1000 {
					sess.termHeight = int(w.Height)
				}
				sess.mu.Unlock()
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "env":
			var envReq struct {
				Name  string
				Value string
			}
			if err := ssh.Unmarshal(req.Payload, &envReq); err == nil && envReq.Name != "" {
				val := telemetry.TruncateValue(envReq.Value, 256)
				if telemetry.IsSensitiveName(envReq.Name) {
					val = "[REDACTED]"
				}
				sess.mu.Lock()
				if sess.envVars == nil {
					sess.envVars = make(map[string]string)
				}
				if len(sess.envVars) < 32 {
					sess.envVars[telemetry.TruncateValue(envReq.Name, 64)] = val
				}
				sess.mu.Unlock()
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "subsystem":
			var subReq struct {
				Name string
			}
			if err := ssh.Unmarshal(req.Payload, &subReq); err == nil && subReq.Name != "" {
				subName := telemetry.TruncateValue(subReq.Name, 64)
				sess.mu.Lock()
				sess.subsystems = append(sess.subsystems, subName)
				campID := sess.campaignID
				actorClass := sess.actorClass
				cv := sess.clientVersion
				user := sess.username
				sess.mu.Unlock()
				m.emitEvent(telemetry.Event{
					TS:            time.Now().UTC(),
					SchemaVersion: telemetry.SchemaVersion,
					Type:          "intent",
					CampaignID:    campID,
					SessionID:     sess.id,
					SrcIPHash:     sess.ipHash,
					SrcIP:         sess.rawIP,
					Protocol:      "ssh",
					Module:        "ssh",
					Persona:       m.persona(),
					ActorClass:    actorClass,
					Fields: map[string]any{
						"kind":           "ssh_subsystem",
						"subsystem":      subName,
						"username":       user,
						"client_version": telemetry.TruncateValue(cv, 256),
					},
				})
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}

		case "exec":
			cmd, ok := parseExecCommand(req.Payload)
			if req.WantReply {
				_ = req.Reply(ok, nil)
			}
			if !ok {
				sendExitStatus(ch, 1)
				return
			}
			res := m.execAndRecord(sess, cmd, true)
			if res.Output != "" {
				_, _ = io.WriteString(ch, res.Output)
			}
			sendExitStatus(ch, 0)
			_ = ch.CloseWrite()
			shellWG.Wait()
			return

		case "shell":
			if shellStarted {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			shellStarted = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			shellWG.Add(1)
			go func() {
				defer shellWG.Done()
				m.runInteractiveShell(ctx, sess, ch)
				sendExitStatus(ch, 0)
				_ = ch.CloseWrite()
				_ = ch.Close()
			}()

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}

	shellWG.Wait()
}

func parseExecCommand(payload []byte) (string, bool) {
	if len(payload) < 4 {
		return "", false
	}
	var p execPayload
	if err := ssh.Unmarshal(payload, &p); err == nil {
		return p.Command, true
	}
	// Manual fallback strictly checking RFC 4254 4-byte length prefix.
	n := binary.BigEndian.Uint32(payload[:4])
	if uint64(n) > uint64(len(payload)-4) {
		return "", false
	}
	return string(payload[4 : 4+n]), true
}

func sendExitStatus(ch ssh.Channel, status uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], status)
	_, _ = ch.SendRequest("exit-status", false, buf[:])
}

func (m *Module) runInteractiveShell(ctx context.Context, sess *sshSession, ch ssh.Channel) {
	writeOut := func(s string) {
		if s == "" {
			return
		}
		_, _ = io.WriteString(ch, s)
		sess.mu.Lock()
		rec := sess.ensureCastLocked(m.castTitle(sess))
		_ = rec.Output(s)
		sess.mu.Unlock()
	}

	writeOut(sess.vfs.Prompt())

	var (
		lineBuf  []byte
		buf      [256]byte
		skipCRNL bool
		escState uint8 // 0=normal, 1=saw ESC, 2=in CSI
	)

	for {
		if ctx.Err() != nil {
			return
		}
		n, err := ch.Read(buf[:])
		if n > 0 {
			for i := 0; i < n; i++ {
				b := buf[i]

				// Skip simple ANSI escape sequences (e.g. arrow keys).
				if escState == 1 {
					if b == '[' || b == 'O' {
						escState = 2
					} else {
						escState = 0
					}
					continue
				}
				if escState == 2 {
					if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '~' {
						escState = 0
					}
					continue
				}
				if b == 0x1b {
					escState = 1
					continue
				}

				if skipCRNL {
					skipCRNL = false
					if b == '\n' {
						continue
					}
				}

				switch b {
				case 0x04: // Ctrl-D
					if len(lineBuf) == 0 {
						writeOut("logout\r\n")
						return
					}

				case 0x03: // Ctrl-C
					lineBuf = lineBuf[:0]
					writeOut("^C\r\n" + sess.vfs.Prompt())

				case 0x7f, 0x08: // Backspace / DEL
					if len(lineBuf) > 0 {
						_, size := utf8.DecodeLastRune(lineBuf)
						if size <= 0 {
							size = 1
						}
						lineBuf = lineBuf[:len(lineBuf)-size]
						writeOut("\b \b")
					}

				case '\r', '\n':
					if b == '\r' {
						skipCRNL = true
					}
					writeOut("\r\n")
					cmd := string(lineBuf)
					lineBuf = lineBuf[:0]

					if strings.TrimSpace(cmd) != "" {
						res := m.execAndRecord(sess, cmd, false)
						if res.Output != "" {
							writeOut(toCRLF(res.Output))
						}
						if res.Exit {
							return
						}
					}
					writeOut(sess.vfs.Prompt())

				default:
					if (b >= 0x20 && b != 0x7f) || b == '\t' {
						if len(lineBuf) < maxShellLineLen {
							lineBuf = append(lineBuf, b)
							writeOut(string(b))
						}
					}
				}
			}
		}
		if err != nil {
			// If EOF arrived after typing a command without trailing newline, execute it.
			if len(strings.TrimSpace(string(lineBuf))) > 0 {
				cmd := string(lineBuf)
				res := m.execAndRecord(sess, cmd, false)
				if res.Output != "" {
					writeOut(toCRLF(res.Output))
				}
			}
			return
		}
	}
}

func (m *Module) execAndRecord(sess *sshSession, cmd string, recordCastOutput bool) vfs.ExecResult {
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
	v := sess.vfs
	rec := sess.ensureCastLocked(m.castTitle(sess))
	_ = rec.Input(cmd + "\n")
	sess.mu.Unlock()

	if think > 0 {
		telemetry.ObserveThinkTime("ssh", think.Seconds())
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

	res := v.Exec(cmd)
	usd := float64(res.Tokens.O200k) * usdPerO200kToken

	sess.mu.Lock()
	if recordCastOutput && res.Output != "" {
		rec := sess.ensureCastLocked(m.castTitle(sess))
		_ = rec.Output(toCRLF(res.Output))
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
	username := sess.username
	authType := sess.authType
	clientVersion := sess.clientVersion
	sess.mu.Unlock()

	if res.Tokens.O200k > 0 {
		telemetry.IncTokensBurned("ssh", "o200k", actorClass, res.Tokens.O200k)
		telemetry.AddEstimatedUSD("mini", usd)
	}
	if res.Tokens.Claude > 0 {
		telemetry.IncTokensBurned("ssh", "claude", actorClass, res.Tokens.Claude)
	}
	if res.Tokens.SP > 0 {
		telemetry.IncTokensBurned("ssh", "sp", actorClass, res.Tokens.SP)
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
		"username":       username,
		"auth_type":      authType,
		"output_bytes":   len(res.Output),
		"output_preview": truncateStr(res.Output, 512),
		"exec":           recordCastOutput,
	}
	if clientVersion != "" {
		cmdFields["client_version"] = telemetry.TruncateValue(clientVersion, 256)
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
		Protocol:      "ssh",
		Module:        "ssh",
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

func (m *Module) finalizeSession(sess *sshSession, endedAt time.Time) {
	sess.mu.Lock()
	rec := sess.ensureCastLocked(m.castTitle(sess))
	_ = rec.Close()
	castBytes := append([]byte(nil), sess.castBuf.Bytes()...)

	cmds := make([]forensics.CommandRecord, len(sess.cmds))
	copy(cmds, sess.cmds)
	totalTokens := sess.totalTokens
	estUSD := sess.estUSD
	campID := sess.campaignID
	username := sess.username
	password := sess.password
	authType := sess.authType
	honeyCredID := sess.honeyCredID
	clientVersion := sess.clientVersion
	ptyReq := sess.ptyReq
	termType := sess.termType
	termW, termH := sess.termWidth, sess.termHeight
	var envCopy map[string]string
	if len(sess.envVars) > 0 {
		envCopy = make(map[string]string, len(sess.envVars))
		for k, v := range sess.envVars {
			envCopy[k] = v
		}
	}
	subCopy := append([]string(nil), sess.subsystems...)
	actorClass := sess.actorClass
	authed := sess.authed
	startedAt := sess.startedAt
	sess.mu.Unlock()

	if !authed {
		return
	}

	if actorClass == "" || actorClass == "unknown" {
		actorClass = classify.Classify(classify.Signals{
			ThinkTime:     avgThinkDuration(cmds),
			RequestCount:  len(cmds),
			RedeemedCred:  authType == "honey_cred",
			HasShellInput: len(cmds) > 0,
		})
	}

	storedPass := password
	if m.maskPasswords() && authType != "pubkey" {
		storedPass = formatMaskedPassword(password)
	}

	rep := forensics.BuildReport(forensics.SessionInput{
		SessionID:   sess.id,
		CampaignID:  campID,
		Protocol:    "ssh",
		SrcIPHash:   sess.ipHash,
		Username:    username,
		Password:    storedPass,
		AuthType:    authType,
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
			Protocol:     "ssh",
			Username:     username,
			Password:     storedPass,
			AuthType:     authType,
			HoneyCredID:  honeyCredID,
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
			_ = m.deps.Store.LinkCampaign(campID, "ssh", actorClass, endedAt)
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
		Protocol:      "ssh",
		Module:        "ssh",
		Persona:       m.persona(),
		Tokens:        totalTokens,
		Estimated:     true,
		ActorClass:    actorClass,
		Fields: func() map[string]any {
			f := map[string]any{
				"duration_ms":    endedAt.Sub(startedAt).Milliseconds(),
				"commands":       len(cmds),
				"auth_type":      authType,
				"username":       username,
				"client_version": telemetry.TruncateValue(clientVersion, 256),
				"pty_requested":  ptyReq,
				"term_width":     termW,
				"term_height":    termH,
				"mitre_tags":     rep.MITRETags,
				"summary":        truncateStr(rep.ExecutiveSummary, 512),
			}
			if termType != "" {
				f["term"] = termType
			}
			if len(envCopy) > 0 {
				f["env_vars"] = envCopy
			}
			if len(subCopy) > 0 {
				f["subsystems"] = subCopy
			}
			return f
		}(),
	})
}

func (m *Module) castTitle(sess *sshSession) string {
	host := "nectar"
	if m.deps != nil && m.deps.Identity != nil && m.deps.Identity.Hostname != "" {
		host = m.deps.Identity.Hostname
	}
	user := sess.username
	if user == "" {
		user = "root"
	}
	return user + "@" + host
}

func toCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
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
