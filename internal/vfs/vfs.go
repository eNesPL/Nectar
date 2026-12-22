package vfs

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
)

const (
	maxOutputBytes    = 128 * 1024 // 128 KB max output per command/exec
	maxRecursionDepth = 6          // max depth for find / ls -R / grep -r
	maxNestingDepth   = 4          // max sh -c / bash -c nesting
	maxSegments       = 32         // max command segments per input line
	maxLineLen        = 16 * 1024  // truncate hostile huge input lines
	maxOverlayNodes   = 256        // max overlay files/dirs per session
	maxOverlayBytes   = 2 << 20    // 2 MB total overlay data per session
	maxHistoryLen     = 1000
	maxEnvVars        = 128
	maxPatternLen     = 256
	defaultPATH       = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// SessionInfo identifies an interactive shell session.
type SessionInfo struct {
	SessionID    string
	CampaignID   string
	CampaignSeed string
	SrcIPHash    string
	Username     string
	Protocol     string
}

// ExecResult contains the output, token accounting, and exit flag of a shell command.
type ExecResult struct {
	Output string
	Tokens core.TokenCounts
	Exit   bool
}

type nodeKind uint8

const (
	nodeDir nodeKind = iota
	nodeFile
	nodeDevice
)

type fsNode struct {
	kind    nodeKind
	mode    uint32
	owner   string
	group   string
	modTime time.Time
	size    int64 // hint for ls when content is generated lazily
	content string
	tokens  core.TokenCounts
	hasTok  bool
	gen     func(s *Session) (string, core.TokenCounts)
}

type overlayNode struct {
	deleted bool
	kind    nodeKind
	mode    uint32
	owner   string
	group   string
	modTime time.Time
	content string
	tokens  core.TokenCounts
}

type resolvedNode struct {
	path    string
	kind    nodeKind
	mode    uint32
	owner   string
	group   string
	modTime time.Time
	size    int64
	isBase  bool
	base    *fsNode
	overlay *overlayNode
}

// Session is an isolated, in-memory virtual Linux filesystem and shell simulator.
// Zero OS processes are spawned and zero outbound network calls are performed.
type Session struct {
	deps *app.Deps
	info SessionInfo

	hostname   string
	domain     string
	uname      string
	bootTime   time.Time
	vfsProfile string
	user       string
	home       string

	base map[string]*fsNode

	mu           sync.Mutex
	cwd          string
	prevCwd      string
	env          map[string]string
	history      []string
	overlay      map[string]*overlayNode
	overlayBytes int
	lastStatus   int

	credIssued bool
	cred       honeycreds.Cred
	genCache   map[string]cachedFile
}

type cachedFile struct {
	content string
	tokens  core.TokenCounts
}

// NewSession constructs a new interactive shell session backed by deterministic VFS content.
func NewSession(d *app.Deps, info SessionInfo) *Session {
	user := strings.TrimSpace(info.Username)
	if user == "" {
		user = "root"
	}
	proto := strings.TrimSpace(info.Protocol)
	if proto == "" {
		proto = "ssh"
	}
	info.Username = user
	info.Protocol = proto

	hostname := "srv-node-01"
	domain := "internal.corpnet.io"
	uname := "Linux srv-node-01 6.5.0-28-generic #29~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux"
	bootTime := time.Date(2026, 11, 2, 4, 17, 23, 0, time.UTC)
	vfsProfile := "linux"

	if d != nil && d.Identity != nil {
		if d.Identity.Hostname != "" {
			hostname = d.Identity.Hostname
		}
		if d.Identity.Domain != "" {
			domain = d.Identity.Domain
		}
		if d.Identity.Uname != "" {
			uname = d.Identity.Uname
		}
		if !d.Identity.BootTime.IsZero() {
			bootTime = d.Identity.BootTime
		}
		if d.Identity.VFSProfile != "" {
			vfsProfile = d.Identity.VFSProfile
		}
	}

	home := "/root"
	if user != "root" {
		if user == "deploy" {
			home = "/home/deploy"
		} else {
			home = "/home/" + sanitizeName(user)
		}
	}

	s := &Session{
		deps:       d,
		info:       info,
		hostname:   hostname,
		domain:     domain,
		uname:      uname,
		bootTime:   bootTime,
		vfsProfile: vfsProfile,
		user:       user,
		home:       home,
		base:       make(map[string]*fsNode),
		cwd:        home,
		prevCwd:    home,
		env: map[string]string{
			"HOME":     home,
			"USER":     user,
			"LOGNAME":  user,
			"SHELL":    "/bin/bash",
			"PATH":     defaultPATH,
			"PWD":      home,
			"HOSTNAME": hostname,
			"TERM":     "xterm-256color",
			"LANG":     "en_US.UTF-8",
		},
		overlay:  make(map[string]*overlayNode),
		genCache: make(map[string]cachedFile),
	}

	s.initBaseTree()

	// Ensure non-root home dir exists if not already present.
	if _, ok := s.base[home]; !ok {
		s.addDir(home, 0o755, user, user, bootTime.Add(3*time.Hour))
	}

	// Pre-populate shell history display from /root/.bash_history if root.
	return s
}

// Prompt returns a realistic interactive shell prompt for the current user, hostname, and cwd.
func (s *Session) Prompt() string {
	s.mu.Lock()
	cwd := s.cwd
	s.mu.Unlock()

	display := cwd
	if cwd == s.home {
		display = "~"
	} else if strings.HasPrefix(cwd, s.home+"/") {
		display = "~" + cwd[len(s.home):]
	}
	sigil := "$"
	if s.user == "root" {
		sigil = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.user, s.hostname, display, sigil)
}

// Cwd returns the current working directory.
func (s *Session) Cwd() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cwd
}

// History returns a copy of commands executed in this session.
func (s *Session) History() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.history))
	copy(out, s.history)
	return out
}

// Exec parses and executes a shell command line entirely in memory.
func (s *Session) Exec(line string) ExecResult {
	if len(line) > maxLineLen {
		line = line[:maxLineLen]
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return ExecResult{}
	}

	s.mu.Lock()
	if len(s.history) < maxHistoryLen {
		s.history = append(s.history, trimmed)
	}
	s.mu.Unlock()

	out, tokens, _, exit := s.execLine(trimmed, 0)
	if len(out) > maxOutputBytes {
		out = truncateOutput(out, maxOutputBytes)
	}
	if tokens.O200k == 0 && len(out) > 0 {
		tokens = estimateTokens(len(out))
	}
	return ExecResult{
		Output: out,
		Tokens: tokens,
		Exit:   exit,
	}
}

func (s *Session) execLine(line string, depth int) (string, core.TokenCounts, int, bool) {
	if depth > maxNestingDepth {
		return "sh: maximum recursion depth exceeded\n", estimateTokens(38), 1, false
	}
	if len(line) > maxLineLen {
		line = line[:maxLineLen]
	}

	list := parseLine(line, s.expandVar)
	if len(list.entries) == 0 {
		return "", core.TokenCounts{}, 0, false
	}

	var out strings.Builder
	var totalTok core.TokenCounts
	status := 0
	exit := false

	segmentsRun := 0
	for i, entry := range list.entries {
		if i > 0 {
			switch list.entries[i-1].nextOp {
			case opAnd:
				if status != 0 {
					continue
				}
			case opOr:
				if status == 0 {
					continue
				}
			}
		}

		if len(entry.pipeline) == 0 {
			continue
		}

		var pipeIn string
		var pipeTok core.TokenCounts
		pipeStatus := 0
		pipeExit := false
		hasPipeInput := false

		for j, cmd := range entry.pipeline {
			segmentsRun++
			if segmentsRun > maxSegments {
				msg := "sh: too many command segments\n"
				appendLimited(&out, msg)
				totalTok.Add(estimateTokens(len(msg)))
				return out.String(), totalTok, 1, false
			}

			res := s.execSingle(cmd, pipeIn, hasPipeInput, pipeTok, depth)
			pipeIn = res.out
			pipeTok = res.tokens
			pipeStatus = res.status
			hasPipeInput = true
			if res.exit {
				pipeExit = true
			}

			// Handle output redirection on each command in pipeline (typically last).
			if cmd.redirOut != "" {
				wStatus, wErr := s.writeRedirect(cmd.redirOut, pipeIn, cmd.redirAppend, pipeTok)
				if wErr != "" {
					appendLimited(&out, wErr)
					totalTok.Add(estimateTokens(len(wErr)))
					pipeStatus = wStatus
				}
				pipeIn = ""
				pipeTok = core.TokenCounts{}
				if j == len(entry.pipeline)-1 {
					hasPipeInput = false
				}
			}
		}

		if pipeIn != "" {
			appendLimited(&out, pipeIn)
			totalTok.Add(pipeTok)
		}
		status = pipeStatus
		s.mu.Lock()
		s.lastStatus = status
		s.mu.Unlock()

		if pipeExit {
			exit = true
			break
		}
	}

	if list.truncated {
		msg := "sh: too many command segments\n"
		appendLimited(&out, msg)
		totalTok.Add(estimateTokens(len(msg)))
		status = 1
	}

	return out.String(), totalTok, status, exit
}

func (s *Session) writeRedirect(target, content string, appendMode bool, tok core.TokenCounts) (int, string) {
	resolved := s.resolvePath(target)
	if resolved == "/dev/null" {
		return 0, ""
	}
	if appendMode {
		existing, _, exists := s.readFileContent(resolved)
		if exists {
			content = existing + content
		}
	}
	if err := s.writeFile(resolved, content, 0o644, tok); err != nil {
		return 1, fmt.Sprintf("sh: %s: %s\n", target, err)
	}
	return 0, ""
}

func (s *Session) expandVar(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch name {
	case "PWD":
		return s.cwd
	case "OLDPWD":
		return s.prevCwd
	case "HOSTNAME":
		return s.hostname
	case "USER", "LOGNAME":
		return s.user
	case "HOME":
		return s.home
	case "?":
		return fmt.Sprintf("%d", s.lastStatus)
	case "$":
		return "1342"
	default:
		if v, ok := s.env[name]; ok {
			return v
		}
		return ""
	}
}

func (s *Session) ensureCred() honeycreds.Cred {
	s.mu.Lock()
	if s.credIssued {
		c := s.cred
		s.mu.Unlock()
		return c
	}
	s.mu.Unlock()

	var c honeycreds.Cred
	if s.deps != nil && s.deps.Creds != nil {
		c = s.deps.Creds.Issue(s.info.CampaignSeed, s.info.SrcIPHash, s.info.Protocol)
	} else {
		// Deterministic offline fallback when Creds manager is absent (e.g. minimal tests).
		h := s.sessionMAC("fallback-cred", s.info.CampaignSeed, s.info.SrcIPHash, s.info.Protocol)
		c = honeycreds.Cred{
			ID:          hex.EncodeToString(h[:8]),
			Username:    "svc_deploy_" + hex.EncodeToString(h[8:10]),
			Password:    "Vlt#" + hex.EncodeToString(h[10:12]) + "aB!" + hex.EncodeToString(h[12:13]),
			CampaignID:  s.info.CampaignID,
			SourceProto: s.info.Protocol,
		}
	}

	s.mu.Lock()
	if !s.credIssued {
		s.cred = c
		s.credIssued = true
	} else {
		c = s.cred
	}
	s.mu.Unlock()
	return c
}

func (s *Session) sessionMAC(parts ...string) [32]byte {
	if s.deps != nil && s.deps.Seeder != nil {
		var out [32]byte
		copy(out[:], s.deps.Seeder.MAC(parts...))
		return out
	}
	h := hmac.New(sha256.New, []byte("nectar-vfs-default:"+s.hostname))
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (s *Session) resolvePath(raw string) string {
	s.mu.Lock()
	cwd := s.cwd
	s.mu.Unlock()
	return s.resolveFrom(cwd, raw)
}

func (s *Session) resolveFrom(cwd, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return cwd
	}
	if raw == "~" {
		return s.home
	}
	if strings.HasPrefix(raw, "~/") {
		raw = s.home + raw[1:]
	}
	if !strings.HasPrefix(raw, "/") {
		raw = cwd + "/" + raw
	}
	cleaned := path.Clean(raw)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func (s *Session) lookupNode(p string) (resolvedNode, bool) {
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	s.mu.Lock()
	ov, hasOv := s.overlay[p]
	s.mu.Unlock()

	if hasOv {
		if ov.deleted {
			return resolvedNode{}, false
		}
		return resolvedNode{
			path:    p,
			kind:    ov.kind,
			mode:    ov.mode,
			owner:   ov.owner,
			group:   ov.group,
			modTime: ov.modTime,
			size:    int64(len(ov.content)),
			overlay: ov,
		}, true
	}

	bn, ok := s.base[p]
	if !ok {
		return resolvedNode{}, false
	}
	sz := bn.size
	if bn.gen == nil {
		sz = int64(len(bn.content))
	}
	return resolvedNode{
		path:    p,
		kind:    bn.kind,
		mode:    bn.mode,
		owner:   bn.owner,
		group:   bn.group,
		modTime: bn.modTime,
		size:    sz,
		isBase:  true,
		base:    bn,
	}, true
}

func (s *Session) readFileContent(p string) (string, core.TokenCounts, bool) {
	rn, ok := s.lookupNode(p)
	if !ok || rn.kind == nodeDir {
		return "", core.TokenCounts{}, false
	}
	if rn.path == "/dev/null" {
		return "", core.TokenCounts{}, true
	}
	if rn.overlay != nil {
		tok := rn.overlay.tokens
		if tok.O200k == 0 && len(rn.overlay.content) > 0 {
			tok = estimateTokens(len(rn.overlay.content))
		}
		return rn.overlay.content, tok, true
	}
	bn := rn.base
	if bn.gen != nil {
		s.mu.Lock()
		cached, hit := s.genCache[rn.path]
		s.mu.Unlock()
		if hit {
			return cached.content, cached.tokens, true
		}
		content, tok := bn.gen(s)
		if tok.O200k == 0 && len(content) > 0 {
			tok = estimateTokens(len(content))
		}
		s.mu.Lock()
		s.genCache[rn.path] = cachedFile{content: content, tokens: tok}
		s.mu.Unlock()
		return content, tok, true
	}
	tok := bn.tokens
	if !bn.hasTok && len(bn.content) > 0 {
		tok = estimateTokens(len(bn.content))
	}
	return bn.content, tok, true
}

func (s *Session) listDir(dir string) ([]resolvedNode, bool) {
	dir = path.Clean(dir)
	if !strings.HasPrefix(dir, "/") {
		dir = "/" + dir
	}
	rn, ok := s.lookupNode(dir)
	if !ok || rn.kind != nodeDir {
		return nil, false
	}

	prefix := dir
	if prefix != "/" {
		prefix += "/"
	}

	seen := make(map[string]resolvedNode)

	for bp := range s.base {
		if !strings.HasPrefix(bp, prefix) || bp == dir {
			continue
		}
		rest := bp[len(prefix):]
		if strings.Contains(rest, "/") {
			continue
		}
		if n, exists := s.lookupNode(bp); exists {
			seen[rest] = n
		}
	}

	s.mu.Lock()
	for op, ov := range s.overlay {
		if !strings.HasPrefix(op, prefix) || op == dir {
			continue
		}
		rest := op[len(prefix):]
		if strings.Contains(rest, "/") {
			continue
		}
		if ov.deleted {
			delete(seen, rest)
			continue
		}
		seen[rest] = resolvedNode{
			path:    op,
			kind:    ov.kind,
			mode:    ov.mode,
			owner:   ov.owner,
			group:   ov.group,
			modTime: ov.modTime,
			size:    int64(len(ov.content)),
			overlay: ov,
		}
	}
	s.mu.Unlock()

	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sortStrings(names)
	out := make([]resolvedNode, 0, len(names))
	for _, name := range names {
		out = append(out, seen[name])
	}
	return out, true
}

func (s *Session) writeFile(p, content string, mode uint32, tok core.TokenCounts) error {
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/dev/null" {
		return nil
	}
	parent := path.Dir(p)
	pn, ok := s.lookupNode(parent)
	if !ok || pn.kind != nodeDir {
		return fmt.Errorf("No such file or directory")
	}
	if existing, ex := s.lookupNode(p); ex && existing.kind == nodeDir {
		return fmt.Errorf("Is a directory")
	}

	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.overlay[p]
	oldLen := 0
	if exists && !old.deleted {
		oldLen = len(old.content)
		if mode == 0 {
			mode = old.mode
		}
	} else if !exists {
		if len(s.overlay) >= maxOverlayNodes {
			return fmt.Errorf("No space left on device")
		}
		if bn, hasBase := s.base[p]; hasBase && mode == 0 {
			mode = bn.mode
		}
	}
	if mode == 0 {
		mode = 0o644
	}

	newTotal := s.overlayBytes - oldLen + len(content)
	if newTotal > maxOverlayBytes {
		return fmt.Errorf("No space left on device")
	}

	s.overlayBytes = newTotal
	s.overlay[p] = &overlayNode{
		kind:    nodeFile,
		mode:    mode,
		owner:   s.user,
		group:   s.user,
		modTime: now,
		content: content,
		tokens:  tok,
	}
	return nil
}

func (s *Session) mkdir(p string, parents bool) error {
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/" {
		return nil
	}
	if rn, ok := s.lookupNode(p); ok {
		if rn.kind == nodeDir {
			if parents {
				return nil
			}
			return fmt.Errorf("File exists")
		}
		return fmt.Errorf("File exists")
	}
	if parents {
		parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
		cur := ""
		for _, part := range parts {
			if part == "" {
				continue
			}
			cur += "/" + part
			if rn, ok := s.lookupNode(cur); ok {
				if rn.kind != nodeDir {
					return fmt.Errorf("Not a directory")
				}
				continue
			}
			if err := s.putOverlayDir(cur); err != nil {
				return err
			}
		}
		return nil
	}
	parent := path.Dir(p)
	pn, ok := s.lookupNode(parent)
	if !ok || pn.kind != nodeDir {
		return fmt.Errorf("No such file or directory")
	}
	return s.putOverlayDir(p)
}

func (s *Session) putOverlayDir(p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.overlay[p]; !exists && len(s.overlay) >= maxOverlayNodes {
		return fmt.Errorf("No space left on device")
	}
	s.overlay[p] = &overlayNode{
		kind:    nodeDir,
		mode:    0o755,
		owner:   s.user,
		group:   s.user,
		modTime: time.Now().UTC(),
	}
	return nil
}

func (s *Session) removeNode(p string, recursive, force bool) error {
	p = path.Clean(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p == "/" {
		return fmt.Errorf("it is dangerous to operate recursively on '/'")
	}
	rn, ok := s.lookupNode(p)
	if !ok {
		if force {
			return nil
		}
		return fmt.Errorf("No such file or directory")
	}
	if rn.kind == nodeDir {
		if !recursive {
			return fmt.Errorf("Is a directory")
		}
		children, _ := s.listDir(p)
		for _, ch := range children {
			if err := s.removeNode(ch.path, true, force); err != nil {
				return err
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if old, exists := s.overlay[p]; exists {
		s.overlayBytes -= len(old.content)
		if s.overlayBytes < 0 {
			s.overlayBytes = 0
		}
		if _, inBase := s.base[p]; inBase {
			s.overlay[p] = &overlayNode{deleted: true}
		} else {
			delete(s.overlay, p)
		}
		return nil
	}
	if len(s.overlay) >= maxOverlayNodes {
		return fmt.Errorf("No space left on device")
	}
	s.overlay[p] = &overlayNode{deleted: true}
	return nil
}

func (s *Session) chmodNode(p string, spec string) error {
	rn, ok := s.lookupNode(p)
	if !ok {
		return fmt.Errorf("No such file or directory")
	}
	newMode := applyChmod(rn.mode, spec)
	now := time.Now().UTC()

	var content string
	var tok core.TokenCounts
	if rn.kind == nodeFile {
		content, tok, _ = s.readFileContent(p)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if ov, exists := s.overlay[p]; exists && !ov.deleted {
		ov.mode = newMode
		ov.modTime = now
		return nil
	}
	if len(s.overlay) >= maxOverlayNodes {
		return fmt.Errorf("No space left on device")
	}
	if s.overlayBytes+len(content) > maxOverlayBytes {
		return fmt.Errorf("No space left on device")
	}
	s.overlayBytes += len(content)
	s.overlay[p] = &overlayNode{
		kind:    rn.kind,
		mode:    newMode,
		owner:   rn.owner,
		group:   rn.group,
		modTime: now,
		content: content,
		tokens:  tok,
	}
	return nil
}

func estimateTokens(byteLen int) core.TokenCounts {
	if byteLen <= 0 {
		return core.TokenCounts{}
	}
	o := int64((byteLen + 2) / 3)
	if o < 1 {
		o = 1
	}
	return core.TokenCounts{
		O200k:  o,
		Claude: int64(float64(o) * 1.10),
		SP:     int64(float64(o) * 1.15),
	}
}

func scaleTokens(tok core.TokenCounts, partLen, fullLen int) core.TokenCounts {
	if partLen <= 0 {
		return core.TokenCounts{}
	}
	if fullLen <= 0 || partLen >= fullLen {
		if tok.O200k > 0 {
			return tok
		}
		return estimateTokens(partLen)
	}
	ratio := float64(partLen) / float64(fullLen)
	o := int64(float64(tok.O200k) * ratio)
	c := int64(float64(tok.Claude) * ratio)
	sp := int64(float64(tok.SP) * ratio)
	if o < 1 {
		o = 1
	}
	if c < 1 {
		c = 1
	}
	if sp < 1 {
		sp = 1
	}
	return core.TokenCounts{O200k: o, Claude: c, SP: sp}
}

func appendLimited(b *strings.Builder, s string) {
	rem := maxOutputBytes - b.Len()
	if rem <= 0 {
		return
	}
	if len(s) <= rem {
		b.WriteString(s)
		return
	}
	b.WriteString(s[:rem])
}

func truncateOutput(out string, limit int) string {
	if len(out) <= limit {
		return out
	}
	const notice = "\n... [output truncated]\n"
	if limit <= len(notice) {
		return out[:limit]
	}
	return out[:limit-len(notice)] + notice
}

func sanitizeName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && i < 32; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	return b.String()
}

func sortStrings(xs []string) {
	// Insertion sort is tiny and avoids extra imports for small directory lists;
	// use simple shell/comb-like sort for safety on larger dirs.
	for gap := len(xs) / 2; gap > 0; gap /= 2 {
		for i := gap; i < len(xs); i++ {
			temp := xs[i]
			j := i
			for j >= gap && xs[j-gap] > temp {
				xs[j] = xs[j-gap]
				j -= gap
			}
			xs[j] = temp
		}
	}
}
