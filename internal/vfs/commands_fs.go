package vfs

import (
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
)

type cmdResult struct {
	out    string
	tokens core.TokenCounts
	status int
	exit   bool
}

func okOut(s string) cmdResult {
	return cmdResult{out: s, tokens: estimateTokens(len(s)), status: 0}
}

func okOutTok(s string, tok core.TokenCounts) cmdResult {
	if tok.O200k == 0 && len(s) > 0 {
		tok = estimateTokens(len(s))
	}
	return cmdResult{out: s, tokens: tok, status: 0}
}

func errOut(s string, status int) cmdResult {
	if status == 0 {
		status = 1
	}
	return cmdResult{out: s, tokens: estimateTokens(len(s)), status: status}
}

func (s *Session) execSingle(cmd parsedCmd, stdin string, hasStdin bool, stdinTok core.TokenCounts, depth int) cmdResult {
	if len(cmd.args) == 0 {
		return cmdResult{out: "", status: 0}
	}

	// Handle inline VAR=val assignments before command (e.g., FOO=bar env).
	args := cmd.args
	for len(args) > 0 && isEnvAssign(args[0]) {
		k, v, _ := strings.Cut(args[0], "=")
		s.setEnv(k, v)
		args = args[1:]
		if len(args) == 0 {
			return cmdResult{status: 0}
		}
	}

	name := args[0]
	rest := args[1:]

	// Direct script execution (./script, /path/to/script).
	if strings.Contains(name, "/") {
		return s.cmdRunScript(name, rest, depth)
	}

	switch name {
	// Navigation & files
	case "ls", "ll", "dir":
		if name == "ll" {
			rest = append([]string{"-la"}, rest...)
		}
		return s.cmdLS(rest)
	case "cd":
		return s.cmdCD(rest)
	case "pwd":
		return okOut(s.Cwd() + "\n")
	case "cat":
		return s.cmdCat(rest, stdin, hasStdin, stdinTok)
	case "head":
		return s.cmdHeadTail(rest, stdin, hasStdin, stdinTok, true)
	case "tail":
		return s.cmdHeadTail(rest, stdin, hasStdin, stdinTok, false)
	case "find":
		return s.cmdFind(rest)
	case "grep", "egrep", "fgrep":
		if name == "fgrep" {
			rest = append([]string{"-F"}, rest...)
		}
		return s.cmdGrep(rest, stdin, hasStdin, stdinTok)
	case "wc":
		return s.cmdWC(rest, stdin, hasStdin)
	case "echo":
		return s.cmdEcho(rest)
	case "printf":
		return s.cmdPrintf(rest)
	case "touch":
		return s.cmdTouch(rest)
	case "mkdir":
		return s.cmdMkdir(rest)
	case "rm":
		return s.cmdRM(rest)
	case "cp":
		return s.cmdCP(rest)
	case "mv":
		return s.cmdMV(rest)
	case "chmod":
		return s.cmdChmod(rest)
	case "chown", "chgrp":
		return cmdResult{status: 0}
	case "base64":
		return s.cmdBase64(rest, stdin, hasStdin)
	case "which", "type", "command":
		return s.cmdWhich(rest)
	case "file":
		return s.cmdFile(rest)
	case "stat":
		return s.cmdStat(rest)
	case "tee":
		return s.cmdTee(rest, stdin, hasStdin, stdinTok)

	// Builtin helpers
	case "true", ":", "sleep", "unset", "read":
		return cmdResult{status: 0}
	case "false":
		return cmdResult{status: 1}
	case "test", "[":
		return s.cmdTest(name, rest)

	// System & recon
	case "uname":
		return s.cmdUname(rest)
	case "id":
		return s.cmdID()
	case "whoami":
		return okOut(s.user + "\n")
	case "hostname":
		return s.cmdHostname(rest)
	case "uptime":
		return s.cmdUptime()
	case "date":
		return s.cmdDate(rest)
	case "ps":
		return s.cmdPS(rest)
	case "env", "printenv":
		return s.cmdEnv(name, rest)
	case "export":
		return s.cmdExport(rest)
	case "history":
		return s.cmdHistory(rest)
	case "dmesg":
		return s.cmdDmesg()
	case "netstat", "ss":
		return s.cmdNetstat(name, rest)
	case "ifconfig", "ip":
		return s.cmdNetwork(name, rest)
	case "df":
		return s.cmdDF(rest)
	case "free":
		return s.cmdFree(rest)
	case "nproc":
		if s.vfsProfile == "router" {
			return okOut("2\n")
		}
		return okOut("4\n")
	case "lscpu":
		return s.cmdLscpu()
	case "w", "who":
		return s.cmdWho(name)
	case "last":
		return s.cmdLast()
	case "sudo":
		return s.cmdSudo(rest, stdin, hasStdin, stdinTok, depth)
	case "git":
		return s.cmdGit(rest)
	case "exit", "logout":
		return cmdResult{out: "logout\n", tokens: estimateTokens(7), status: 0, exit: true}
	case "clear":
		return okOut("\x1b[2J\x1b[H")
	case "help":
		return s.cmdHelp()

	// Simulated network & package managers (zero egress!)
	case "curl":
		return s.cmdCurl(rest)
	case "wget":
		return s.cmdWget(rest)
	case "tftp":
		return s.cmdTftp(rest)
	case "busybox":
		if len(rest) == 0 {
			return okOut("BusyBox v1.36.1 multi-call binary.\n")
		}
		return s.execSingle(parsedCmd{args: rest}, stdin, hasStdin, stdinTok, depth)
	case "apt", "apt-get", "yum", "dnf", "apk", "pip", "pip3", "npm":
		return s.cmdPkgManager(name, rest)
	case "sh", "bash", "ash", "dash":
		return s.cmdShell(name, rest, depth)

	// Harmless wrappers often seen in recon/malware one-liners
	case "nohup":
		if len(rest) == 0 {
			return cmdResult{status: 0}
		}
		return s.execSingle(parsedCmd{args: rest}, stdin, hasStdin, stdinTok, depth)
	case "python", "python3", "perl":
		return s.cmdInterpreter(name, rest)
	case "crontab":
		return s.cmdCrontab(rest)
	case "systemctl", "service":
		return s.cmdSystemctl(rest)
	case "useradd", "adduser", "passwd":
		return cmdResult{status: 0}
	default:
		return errOut(fmt.Sprintf("%s: command not found\n", name), 127)
	}
}

func isEnvAssign(arg string) bool {
	eq := strings.IndexByte(arg, '=')
	if eq <= 0 {
		return false
	}
	if !isVarStart(arg[0]) {
		return false
	}
	for i := 1; i < eq; i++ {
		if !isVarChar(arg[i]) {
			return false
		}
	}
	return true
}

func (s *Session) setEnv(k, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.env[k]; !exists && len(s.env) >= maxEnvVars {
		return
	}
	s.env[k] = v
}

func (s *Session) cmdLS(args []string) cmdResult {
	var showAll, longFmt, recursive bool
	var targets []string

	for _, a := range args {
		if strings.HasPrefix(a, "--") {
			if a == "--all" {
				showAll = true
			} else if a == "--recursive" {
				recursive = true
			}
			continue
		}
		if len(a) > 1 && a[0] == '-' {
			for i := 1; i < len(a); i++ {
				switch a[i] {
				case 'a', 'A':
					showAll = true
				case 'l':
					longFmt = true
				case 'R':
					recursive = true
				case 'h', '1', 'F', 't', 'r', 'S', 'd':
					// accepted cosmetic flags
				}
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		targets = []string{s.Cwd()}
	}

	var b strings.Builder
	status := 0
	for ti, raw := range targets {
		p := s.resolvePath(raw)
		rn, ok := s.lookupNode(p)
		if !ok {
			fmt.Fprintf(&b, "ls: cannot access '%s': No such file or directory\n", raw)
			status = 2
			continue
		}
		if rn.kind != nodeDir {
			if longFmt {
				b.WriteString(formatLongEntry(rn, path.Base(rn.path)))
			} else {
				b.WriteString(raw)
				b.WriteByte('\n')
			}
			continue
		}
		if len(targets) > 1 && !recursive {
			if ti > 0 {
				b.WriteByte('\n')
			}
			fmt.Fprintf(&b, "%s:\n", raw)
		}
		if recursive {
			s.lsRecursive(&b, p, raw, showAll, longFmt, 0)
		} else {
			s.lsSingleDir(&b, p, showAll, longFmt)
		}
		if b.Len() >= maxOutputBytes {
			break
		}
	}
	out := b.String()
	return cmdResult{out: out, tokens: estimateTokens(len(out)), status: status}
}

func (s *Session) lsSingleDir(b *strings.Builder, dir string, showAll, longFmt bool) {
	entries, ok := s.listDir(dir)
	if !ok {
		return
	}
	if longFmt {
		var total int64
		for _, e := range entries {
			if !showAll && strings.HasPrefix(path.Base(e.path), ".") {
				continue
			}
			total += (e.size + 4095) / 4096
		}
		fmt.Fprintf(b, "total %d\n", total*4)
		if showAll {
			dn, _ := s.lookupNode(dir)
			appendLimited(b, formatLongEntry(dn, "."))
			pn, _ := s.lookupNode(path.Dir(dir))
			appendLimited(b, formatLongEntry(pn, ".."))
		}
	}
	var names []string
	for _, e := range entries {
		name := path.Base(e.path)
		if !showAll && strings.HasPrefix(name, ".") {
			continue
		}
		if longFmt {
			appendLimited(b, formatLongEntry(e, name))
		} else {
			names = append(names, name)
		}
	}
	if !longFmt && len(names) > 0 {
		appendLimited(b, strings.Join(names, "  ")+"\n")
	}
}

func (s *Session) lsRecursive(b *strings.Builder, dir, label string, showAll, longFmt bool, depth int) {
	if depth > maxRecursionDepth || b.Len() >= maxOutputBytes {
		return
	}
	appendLimited(b, label+":\n")
	s.lsSingleDir(b, dir, showAll, longFmt)
	entries, ok := s.listDir(dir)
	if !ok {
		return
	}
	for _, e := range entries {
		if b.Len() >= maxOutputBytes {
			return
		}
		if e.kind != nodeDir {
			continue
		}
		name := path.Base(e.path)
		if !showAll && strings.HasPrefix(name, ".") {
			continue
		}
		childLabel := label
		if childLabel == "/" {
			childLabel = "/" + name
		} else {
			childLabel = strings.TrimSuffix(childLabel, "/") + "/" + name
		}
		appendLimited(b, "\n")
		s.lsRecursive(b, e.path, childLabel, showAll, longFmt, depth+1)
	}
}

func formatLongEntry(n resolvedNode, name string) string {
	typeChar := '-'
	switch n.kind {
	case nodeDir:
		typeChar = 'd'
	case nodeDevice:
		typeChar = 'c'
	}
	perms := formatMode(n.mode)
	links := 1
	if n.kind == nodeDir {
		links = 2
	}
	owner := n.owner
	if owner == "" {
		owner = "root"
	}
	group := n.group
	if group == "" {
		group = "root"
	}
	t := n.modTime
	if t.IsZero() {
		t = time.Date(2026, 11, 2, 4, 17, 0, 0, time.UTC)
	}
	return fmt.Sprintf("%c%s %2d %-8s %-8s %6d %s %s\n",
		typeChar, perms, links, owner, group, n.size, t.Format("Jan _2 15:04"), name)
}

func formatMode(mode uint32) string {
	const chars = "rwxrwxrwx"
	var out [9]byte
	for i := 0; i < 9; i++ {
		if mode&(1<<uint(8-i)) != 0 {
			out[i] = chars[i]
		} else {
			out[i] = '-'
		}
	}
	return string(out[:])
}

func (s *Session) cmdCD(args []string) cmdResult {
	target := s.home
	if len(args) > 0 {
		if args[0] == "-" {
			s.mu.Lock()
			target = s.prevCwd
			s.mu.Unlock()
		} else {
			target = s.resolvePath(args[0])
		}
	}
	rn, ok := s.lookupNode(target)
	if !ok {
		return errOut(fmt.Sprintf("bash: cd: %s: No such file or directory\n", args[0]), 1)
	}
	if rn.kind != nodeDir {
		return errOut(fmt.Sprintf("bash: cd: %s: Not a directory\n", args[0]), 1)
	}
	s.mu.Lock()
	old := s.cwd
	s.prevCwd = old
	s.cwd = rn.path
	s.env["OLDPWD"] = old
	s.env["PWD"] = rn.path
	s.mu.Unlock()
	if len(args) > 0 && args[0] == "-" {
		return okOut(rn.path + "\n")
	}
	return cmdResult{status: 0}
}

func (s *Session) cmdCat(args []string, stdin string, hasStdin bool, stdinTok core.TokenCounts) cmdResult {
	numberLines := false
	var files []string
	for _, a := range args {
		if a == "-n" {
			numberLines = true
			continue
		}
		if a == "-A" || a == "-v" || a == "-E" || a == "-T" || a == "--" {
			continue
		}
		files = append(files, a)
	}
	if len(files) == 0 {
		if hasStdin {
			out := stdin
			if numberLines {
				out = addLineNumbers(out)
			}
			return okOutTok(out, stdinTok)
		}
		return cmdResult{status: 0}
	}

	var b strings.Builder
	var tok core.TokenCounts
	status := 0
	for _, raw := range files {
		if raw == "-" {
			appendLimited(&b, stdin)
			tok.Add(stdinTok)
			continue
		}
		p := s.resolvePath(raw)
		rn, ok := s.lookupNode(p)
		if !ok {
			msg := fmt.Sprintf("cat: %s: No such file or directory\n", raw)
			appendLimited(&b, msg)
			tok.Add(estimateTokens(len(msg)))
			status = 1
			continue
		}
		if rn.kind == nodeDir {
			msg := fmt.Sprintf("cat: %s: Is a directory\n", raw)
			appendLimited(&b, msg)
			tok.Add(estimateTokens(len(msg)))
			status = 1
			continue
		}
		content, ft, _ := s.readFileContent(p)
		if numberLines {
			content = addLineNumbers(content)
		}
		appendLimited(&b, content)
		tok.Add(ft)
	}
	return cmdResult{out: b.String(), tokens: tok, status: status}
}

func addLineNumbers(s string) string {
	lines := strings.Split(s, "\n")
	var b strings.Builder
	for i, ln := range lines {
		if i == len(lines)-1 && ln == "" {
			break
		}
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, ln)
	}
	return b.String()
}

func (s *Session) cmdHeadTail(args []string, stdin string, hasStdin bool, stdinTok core.TokenCounts, isHead bool) cmdResult {
	linesCount := 10
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-n" && i+1 < len(args) {
			if n, err := strconv.Atoi(strings.TrimPrefix(args[i+1], "+")); err == nil && n >= 0 {
				linesCount = n
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-n") && len(a) > 2 {
			if n, err := strconv.Atoi(strings.TrimPrefix(a[2:], "+")); err == nil && n >= 0 {
				linesCount = n
			}
			continue
		}
		if len(a) > 1 && a[0] == '-' {
			if n, err := strconv.Atoi(a[1:]); err == nil && n >= 0 {
				linesCount = n
				continue
			}
		}
		files = append(files, a)
	}
	if linesCount > 5000 {
		linesCount = 5000
	}

	sliceLines := func(content string, fullTok core.TokenCounts) (string, core.TokenCounts) {
		if content == "" || linesCount == 0 {
			return "", core.TokenCounts{}
		}
		lines := strings.Split(content, "\n")
		hadTrailing := len(lines) > 0 && lines[len(lines)-1] == ""
		if hadTrailing {
			lines = lines[:len(lines)-1]
		}
		var picked []string
		if isHead {
			if linesCount < len(lines) {
				picked = lines[:linesCount]
			} else {
				picked = lines
			}
		} else {
			if linesCount < len(lines) {
				picked = lines[len(lines)-linesCount:]
			} else {
				picked = lines
			}
		}
		out := strings.Join(picked, "\n")
		if len(picked) > 0 {
			out += "\n"
		}
		return out, scaleTokens(fullTok, len(out), len(content))
	}

	if len(files) == 0 {
		if hasStdin {
			out, tok := sliceLines(stdin, stdinTok)
			return okOutTok(out, tok)
		}
		return cmdResult{status: 0}
	}

	var b strings.Builder
	var tok core.TokenCounts
	status := 0
	for i, raw := range files {
		p := s.resolvePath(raw)
		content, ft, ok := s.readFileContent(p)
		if !ok {
			name := "head"
			if !isHead {
				name = "tail"
			}
			msg := fmt.Sprintf("%s: cannot open '%s' for reading: No such file or directory\n", name, raw)
			appendLimited(&b, msg)
			tok.Add(estimateTokens(len(msg)))
			status = 1
			continue
		}
		if len(files) > 1 {
			if i > 0 {
				appendLimited(&b, "\n")
			}
			appendLimited(&b, fmt.Sprintf("==> %s <==\n", raw))
		}
		out, st := sliceLines(content, ft)
		appendLimited(&b, out)
		tok.Add(st)
	}
	return cmdResult{out: b.String(), tokens: tok, status: status}
}

func (s *Session) cmdFind(args []string) cmdResult {
	var roots []string
	namePat := ""
	typeFilter := ""
	maxDepth := maxRecursionDepth

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-name", "-iname":
			if i+1 < len(args) {
				namePat = args[i+1]
				i++
			}
		case "-maxdepth":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n >= 0 {
					if n < maxDepth {
						maxDepth = n
					}
				}
				i++
			}
		case "-type":
			if i+1 < len(args) {
				typeFilter = args[i+1]
				i++
			}
		case "-o", "-a", "-print", "-ls":
			// ignore extra find expressions safely
		default:
			if strings.HasPrefix(a, "-") {
				continue
			}
			roots = append(roots, a)
		}
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}

	var b strings.Builder
	status := 0
	var walk func(absPath, display string, depth int)
	walk = func(absPath, display string, depth int) {
		if depth > maxDepth || b.Len() >= maxOutputBytes {
			return
		}
		rn, ok := s.lookupNode(absPath)
		if !ok {
			return
		}
		base := path.Base(absPath)
		matchName := true
		if namePat != "" {
			if m, err := path.Match(namePat, base); err == nil {
				matchName = m
			} else {
				matchName = strings.Contains(base, namePat)
			}
		}
		matchType := true
		switch typeFilter {
		case "f":
			matchType = (rn.kind == nodeFile)
		case "d":
			matchType = (rn.kind == nodeDir)
		}
		if matchName && matchType {
			appendLimited(&b, display+"\n")
		}
		if rn.kind != nodeDir || depth >= maxDepth {
			return
		}
		children, ok := s.listDir(absPath)
		if !ok {
			return
		}
		for _, ch := range children {
			if b.Len() >= maxOutputBytes {
				return
			}
			cname := path.Base(ch.path)
			nextDisp := display
			if nextDisp == "/" {
				nextDisp = "/" + cname
			} else {
				nextDisp = strings.TrimSuffix(nextDisp, "/") + "/" + cname
			}
			walk(ch.path, nextDisp, depth+1)
		}
	}

	for _, r := range roots {
		abs := s.resolvePath(r)
		if _, ok := s.lookupNode(abs); !ok {
			fmt.Fprintf(&b, "find: '%s': No such file or directory\n", r)
			status = 1
			continue
		}
		walk(abs, r, 0)
	}
	out := b.String()
	return cmdResult{out: out, tokens: estimateTokens(len(out)), status: status}
}

func (s *Session) cmdGrep(args []string, stdin string, hasStdin bool, stdinTok core.TokenCounts) cmdResult {
	var ignoreCase, recursive, showLineNum, invert, fixed, countOnly, filesOnly bool
	var positional []string

	for _, a := range args {
		if a == "--" {
			continue
		}
		if len(a) > 1 && a[0] == '-' && !strings.HasPrefix(a, "--") {
			for i := 1; i < len(a); i++ {
				switch a[i] {
				case 'i':
					ignoreCase = true
				case 'r', 'R':
					recursive = true
				case 'n':
					showLineNum = true
				case 'v':
					invert = true
				case 'F':
					fixed = true
				case 'c':
					countOnly = true
				case 'l':
					filesOnly = true
				case 'E', 'e', 'o', 'h', 'H', 'q', 's':
					// tolerated flags
				}
			}
			continue
		}
		positional = append(positional, a)
	}
	if len(positional) == 0 {
		return errOut("Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2)
	}

	pattern := positional[0]
	if len(pattern) > maxPatternLen {
		pattern = pattern[:maxPatternLen]
	}
	targets := positional[1:]

	var matcher func(string) bool
	if fixed {
		needle := pattern
		if ignoreCase {
			needle = strings.ToLower(needle)
			matcher = func(ln string) bool { return strings.Contains(strings.ToLower(ln), needle) }
		} else {
			matcher = func(ln string) bool { return strings.Contains(ln, needle) }
		}
	} else {
		rePat := pattern
		if ignoreCase {
			rePat = "(?i)" + rePat
		}
		re, err := regexp.Compile(rePat)
		if err != nil {
			// Safe literal fallback on invalid RE2 pattern.
			needle := pattern
			if ignoreCase {
				needle = strings.ToLower(needle)
				matcher = func(ln string) bool { return strings.Contains(strings.ToLower(ln), needle) }
			} else {
				matcher = func(ln string) bool { return strings.Contains(ln, needle) }
			}
		} else {
			matcher = re.MatchString
		}
	}

	var b strings.Builder
	matchedAny := false

	scanText := func(label, content string, prefixLabel bool) {
		lines := strings.Split(content, "\n")
		count := 0
		for idx, ln := range lines {
			if idx == len(lines)-1 && ln == "" {
				continue
			}
			hit := matcher(ln)
			if invert {
				hit = !hit
			}
			if !hit {
				continue
			}
			matchedAny = true
			count++
			if filesOnly {
				appendLimited(&b, label+"\n")
				return
			}
			if countOnly {
				continue
			}
			var lineOut strings.Builder
			if prefixLabel {
				lineOut.WriteString(label)
				lineOut.WriteByte(':')
			}
			if showLineNum {
				fmt.Fprintf(&lineOut, "%d:", idx+1)
			}
			lineOut.WriteString(ln)
			lineOut.WriteByte('\n')
			appendLimited(&b, lineOut.String())
			if b.Len() >= maxOutputBytes {
				return
			}
		}
		if countOnly {
			if prefixLabel {
				appendLimited(&b, fmt.Sprintf("%s:%d\n", label, count))
			} else {
				appendLimited(&b, fmt.Sprintf("%d\n", count))
			}
		}
	}

	if len(targets) == 0 {
		if hasStdin {
			scanText("(standard input)", stdin, false)
		}
		out := b.String()
		st := 1
		if matchedAny {
			st = 0
		}
		return cmdResult{out: out, tokens: scaleTokens(stdinTok, len(out), len(stdin)), status: st}
	}

	var walk func(abs, disp string, depth int, prefix bool)
	walk = func(abs, disp string, depth int, prefix bool) {
		if depth > maxRecursionDepth || b.Len() >= maxOutputBytes {
			return
		}
		rn, ok := s.lookupNode(abs)
		if !ok {
			return
		}
		if rn.kind == nodeDir {
			if !recursive {
				appendLimited(&b, fmt.Sprintf("grep: %s: Is a directory\n", disp))
				return
			}
			children, _ := s.listDir(abs)
			for _, ch := range children {
				cname := path.Base(ch.path)
				next := strings.TrimSuffix(disp, "/") + "/" + cname
				if disp == "/" {
					next = "/" + cname
				}
				walk(ch.path, next, depth+1, true)
			}
			return
		}
		content, _, ok := s.readFileContent(abs)
		if !ok {
			return
		}
		scanText(disp, content, prefix)
	}

	prefix := len(targets) > 1 || recursive
	for _, raw := range targets {
		abs := s.resolvePath(raw)
		if _, ok := s.lookupNode(abs); !ok {
			appendLimited(&b, fmt.Sprintf("grep: %s: No such file or directory\n", raw))
			continue
		}
		walk(abs, raw, 0, prefix)
	}

	out := b.String()
	st := 1
	if matchedAny {
		st = 0
	}
	return cmdResult{out: out, tokens: estimateTokens(len(out)), status: st}
}

func (s *Session) cmdWC(args []string, stdin string, hasStdin bool) cmdResult {
	var optL, optW, optC bool
	var files []string
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' {
			for i := 1; i < len(a); i++ {
				switch a[i] {
				case 'l':
					optL = true
				case 'w':
					optW = true
				case 'c', 'm':
					optC = true
				}
			}
			continue
		}
		files = append(files, a)
	}
	if !optL && !optW && !optC {
		optL, optW, optC = true, true, true
	}

	fmtWC := func(content, label string) string {
		lines := strings.Count(content, "\n")
		words := len(strings.Fields(content))
		bytes := len(content)
		var parts []string
		if optL {
			parts = append(parts, strconv.Itoa(lines))
		}
		if optW {
			parts = append(parts, strconv.Itoa(words))
		}
		if optC {
			parts = append(parts, strconv.Itoa(bytes))
		}
		res := strings.Join(parts, " ")
		if label != "" {
			res += " " + label
		}
		return res + "\n"
	}

	if len(files) == 0 {
		if hasStdin {
			return okOut(fmtWC(stdin, ""))
		}
		return okOut("0\n")
	}

	var b strings.Builder
	status := 0
	for _, raw := range files {
		p := s.resolvePath(raw)
		content, _, ok := s.readFileContent(p)
		if !ok {
			fmt.Fprintf(&b, "wc: %s: No such file or directory\n", raw)
			status = 1
			continue
		}
		b.WriteString(fmtWC(content, raw))
	}
	return cmdResult{out: b.String(), tokens: estimateTokens(b.Len()), status: status}
}

func (s *Session) cmdEcho(args []string) cmdResult {
	noNewline := false
	interp := false
	i := 0
	for i < len(args) {
		switch args[i] {
		case "-n":
			noNewline = true
			i++
		case "-e":
			interp = true
			i++
		case "-ne", "-en":
			noNewline = true
			interp = true
			i++
		case "-E":
			interp = false
			i++
		default:
			goto done
		}
	}
done:
	out := strings.Join(args[i:], " ")
	if interp {
		out = unescapeText(out)
	}
	if !noNewline {
		out += "\n"
	}
	return okOut(out)
}

func (s *Session) cmdPrintf(args []string) cmdResult {
	if len(args) == 0 {
		return cmdResult{status: 0}
	}
	tmpl := unescapeText(args[0])
	if len(args) == 1 {
		return okOut(tmpl)
	}
	var b strings.Builder
	argIdx := 1
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '%' && i+1 < len(tmpl) {
			next := tmpl[i+1]
			if next == '%' {
				b.WriteByte('%')
				i++
				continue
			}
			val := ""
			if argIdx < len(args) {
				val = args[argIdx]
				argIdx++
			}
			switch next {
			case 's':
				b.WriteString(val)
			case 'b':
				b.WriteString(unescapeText(val))
			case 'd', 'i':
				n, _ := strconv.Atoi(val)
				b.WriteString(strconv.Itoa(n))
			case 'x':
				n, _ := strconv.Atoi(val)
				fmt.Fprintf(&b, "%x", n)
			default:
				b.WriteByte('%')
				b.WriteByte(next)
			}
			i++
			continue
		}
		b.WriteByte(tmpl[i])
	}
	return okOut(b.String())
}

func unescapeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte(s[i+1])
			}
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (s *Session) cmdTouch(args []string) cmdResult {
	status := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		p := s.resolvePath(a)
		if existing, ok := s.lookupNode(p); ok {
			if existing.kind == nodeFile {
				content, tok, _ := s.readFileContent(p)
				if err := s.writeFile(p, content, existing.mode, tok); err != nil {
					return errOut(fmt.Sprintf("touch: cannot touch '%s': %s\n", a, err), 1)
				}
			}
			continue
		}
		if err := s.writeFile(p, "", 0o644, core.TokenCounts{}); err != nil {
			status = 1
			return errOut(fmt.Sprintf("touch: cannot touch '%s': %s\n", a, err), status)
		}
	}
	return cmdResult{status: status}
}

func (s *Session) cmdMkdir(args []string) cmdResult {
	parents := false
	var dirs []string
	for _, a := range args {
		if a == "-p" || a == "--parents" {
			parents = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		dirs = append(dirs, a)
	}
	if len(dirs) == 0 {
		return errOut("mkdir: missing operand\n", 1)
	}
	var b strings.Builder
	status := 0
	for _, raw := range dirs {
		if err := s.mkdir(s.resolvePath(raw), parents); err != nil {
			fmt.Fprintf(&b, "mkdir: cannot create directory '%s': %s\n", raw, err)
			status = 1
		}
	}
	return cmdResult{out: b.String(), tokens: estimateTokens(b.Len()), status: status}
}

func (s *Session) cmdRM(args []string) cmdResult {
	recursive, force := false, false
	var targets []string
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' {
			for i := 1; i < len(a); i++ {
				switch a[i] {
				case 'r', 'R':
					recursive = true
				case 'f':
					force = true
				}
			}
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 && !force {
		return errOut("rm: missing operand\n", 1)
	}
	var b strings.Builder
	status := 0
	for _, raw := range targets {
		if err := s.removeNode(s.resolvePath(raw), recursive, force); err != nil {
			fmt.Fprintf(&b, "rm: cannot remove '%s': %s\n", raw, err)
			status = 1
		}
	}
	return cmdResult{out: b.String(), tokens: estimateTokens(b.Len()), status: status}
}

func (s *Session) cmdCP(args []string) cmdResult {
	var files []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		files = append(files, a)
	}
	if len(files) < 2 {
		return errOut("cp: missing file operand\n", 1)
	}
	src := s.resolvePath(files[0])
	dst := s.resolvePath(files[1])
	sn, ok := s.lookupNode(src)
	if !ok {
		return errOut(fmt.Sprintf("cp: cannot stat '%s': No such file or directory\n", files[0]), 1)
	}
	if sn.kind == nodeDir {
		return errOut(fmt.Sprintf("cp: -r not specified; omitting directory '%s'\n", files[0]), 1)
	}
	if dn, dok := s.lookupNode(dst); dok && dn.kind == nodeDir {
		dst = path.Join(dst, path.Base(src))
	}
	content, tok, _ := s.readFileContent(src)
	if err := s.writeFile(dst, content, sn.mode, tok); err != nil {
		return errOut(fmt.Sprintf("cp: cannot create '%s': %s\n", files[1], err), 1)
	}
	return cmdResult{status: 0}
}

func (s *Session) cmdMV(args []string) cmdResult {
	var files []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		files = append(files, a)
	}
	if len(files) < 2 {
		return errOut("mv: missing file operand\n", 1)
	}
	src := s.resolvePath(files[0])
	dst := s.resolvePath(files[1])
	sn, ok := s.lookupNode(src)
	if !ok {
		return errOut(fmt.Sprintf("mv: cannot stat '%s': No such file or directory\n", files[0]), 1)
	}
	if dn, dok := s.lookupNode(dst); dok && dn.kind == nodeDir {
		dst = path.Join(dst, path.Base(src))
	}
	if sn.kind == nodeFile {
		content, tok, _ := s.readFileContent(src)
		if err := s.writeFile(dst, content, sn.mode, tok); err != nil {
			return errOut(fmt.Sprintf("mv: cannot move to '%s': %s\n", files[1], err), 1)
		}
	} else {
		if err := s.mkdir(dst, true); err != nil {
			return errOut(fmt.Sprintf("mv: cannot move to '%s': %s\n", files[1], err), 1)
		}
	}
	_ = s.removeNode(src, true, true)
	return cmdResult{status: 0}
}

func (s *Session) cmdChmod(args []string) cmdResult {
	var filtered []string
	for _, a := range args {
		if a == "-R" || a == "-f" || a == "-v" {
			continue
		}
		filtered = append(filtered, a)
	}
	if len(filtered) < 2 {
		return errOut("chmod: missing operand\n", 1)
	}
	spec := filtered[0]
	for _, raw := range filtered[1:] {
		if err := s.chmodNode(s.resolvePath(raw), spec); err != nil {
			return errOut(fmt.Sprintf("chmod: cannot access '%s': %s\n", raw, err), 1)
		}
	}
	return cmdResult{status: 0}
}

func applyChmod(cur uint32, spec string) uint32 {
	if v, err := strconv.ParseUint(spec, 8, 32); err == nil {
		return uint32(v & 0o7777)
	}
	mode := cur
	for _, clause := range strings.Split(spec, ",") {
		if clause == "" {
			continue
		}
		who := uint32(0)
		idx := 0
		for idx < len(clause) {
			switch clause[idx] {
			case 'u':
				who |= 0o700
			case 'g':
				who |= 0o070
			case 'o':
				who |= 0o007
			case 'a':
				who |= 0o777
			default:
				goto op
			}
			idx++
		}
	op:
		if who == 0 {
			who = 0o777
		}
		if idx >= len(clause) {
			continue
		}
		action := clause[idx]
		idx++
		bits := uint32(0)
		for idx < len(clause) {
			switch clause[idx] {
			case 'r':
				bits |= 0o444
			case 'w':
				bits |= 0o222
			case 'x':
				bits |= 0o111
			}
			idx++
		}
		mask := who & bits
		switch action {
		case '+':
			mode |= mask
		case '-':
			mode &^= mask
		case '=':
			mode = (mode &^ who) | mask
		}
	}
	return mode
}

func (s *Session) cmdBase64(args []string, stdin string, hasStdin bool) cmdResult {
	decode := false
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-d", "--decode":
			decode = true
		case "-w", "--wrap":
			i++
		default:
			if strings.HasPrefix(a, "-") {
				continue
			}
			files = append(files, a)
		}
	}

	input := stdin
	if len(files) > 0 {
		p := s.resolvePath(files[0])
		content, _, ok := s.readFileContent(p)
		if !ok {
			return errOut(fmt.Sprintf("base64: %s: No such file or directory\n", files[0]), 1)
		}
		input = content
	} else if !hasStdin {
		return cmdResult{status: 0}
	}

	if decode {
		cleaned := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, input)
		dec, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(cleaned)
			if err != nil {
				return errOut("base64: invalid input\n", 1)
			}
		}
		return okOut(string(dec))
	}
	return okOut(base64.StdEncoding.EncodeToString([]byte(input)) + "\n")
}

func (s *Session) cmdWhich(args []string) cmdResult {
	var b strings.Builder
	status := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		cand1 := "/usr/bin/" + a
		cand2 := "/usr/local/bin/" + a
		if _, ok := s.lookupNode(cand2); ok {
			b.WriteString(cand2 + "\n")
		} else if _, ok := s.lookupNode(cand1); ok {
			b.WriteString(cand1 + "\n")
		} else {
			status = 1
		}
	}
	return cmdResult{out: b.String(), tokens: estimateTokens(b.Len()), status: status}
}

func (s *Session) cmdFile(args []string) cmdResult {
	var b strings.Builder
	status := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		p := s.resolvePath(a)
		rn, ok := s.lookupNode(p)
		if !ok {
			fmt.Fprintf(&b, "%s: cannot open `%s' (No such file or directory)\n", a, a)
			status = 1
			continue
		}
		switch rn.kind {
		case nodeDir:
			fmt.Fprintf(&b, "%s: directory\n", a)
		case nodeDevice:
			fmt.Fprintf(&b, "%s: character special\n", a)
		default:
			content, _, _ := s.readFileContent(p)
			desc := "ASCII text"
			if strings.HasPrefix(content, "#!") {
				desc = "Bourne-Again shell script, ASCII text executable"
			} else if strings.HasPrefix(content, "\x7fELF") {
				desc = "ELF 64-bit LSB executable, x86-64"
			} else if strings.HasSuffix(p, ".sql") {
				desc = "SQL source, ASCII text"
			} else if strings.HasSuffix(p, ".md") {
				desc = "Markdown document, UTF-8 text"
			} else if len(content) == 0 {
				desc = "empty"
			}
			fmt.Fprintf(&b, "%s: %s\n", a, desc)
		}
	}
	return cmdResult{out: b.String(), tokens: estimateTokens(b.Len()), status: status}
}

func (s *Session) cmdStat(args []string) cmdResult {
	var b strings.Builder
	status := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		p := s.resolvePath(a)
		rn, ok := s.lookupNode(p)
		if !ok {
			fmt.Fprintf(&b, "stat: cannot stat '%s': No such file or directory\n", a)
			status = 1
			continue
		}
		kindName := "regular file"
		if rn.kind == nodeDir {
			kindName = "directory"
		} else if rn.kind == nodeDevice {
			kindName = "character special file"
		}
		fmt.Fprintf(&b, "  File: %s\n  Size: %d\tBlocks: %d\t%s\nAccess: (%04o/%s)  Uid: (%s)   Gid: (%s)\nModify: %s\n",
			a, rn.size, (rn.size+511)/512, kindName,
			rn.mode&0o7777, formatMode(rn.mode), rn.owner, rn.group,
			rn.modTime.Format("2006-01-02 15:04:05.000000000 +0000"))
	}
	return cmdResult{out: b.String(), tokens: estimateTokens(b.Len()), status: status}
}

func (s *Session) cmdTee(args []string, stdin string, hasStdin bool, stdinTok core.TokenCounts) cmdResult {
	appendMode := false
	var files []string
	for _, a := range args {
		if a == "-a" || a == "--append" {
			appendMode = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		files = append(files, a)
	}
	if !hasStdin {
		return cmdResult{status: 0}
	}
	for _, raw := range files {
		if _, errMsg := s.writeRedirect(raw, stdin, appendMode, stdinTok); errMsg != "" {
			return errOut(errMsg, 1)
		}
	}
	return okOutTok(stdin, stdinTok)
}

func (s *Session) cmdTest(name string, args []string) cmdResult {
	if name == "[" && len(args) > 0 && args[len(args)-1] == "]" {
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		return cmdResult{status: 1}
	}
	if len(args) == 2 {
		p := s.resolvePath(args[1])
		rn, ok := s.lookupNode(p)
		switch args[0] {
		case "-e":
			if ok {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		case "-f":
			if ok && rn.kind == nodeFile {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		case "-d":
			if ok && rn.kind == nodeDir {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		case "-z":
			if args[1] == "" {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		case "-n":
			if args[1] != "" {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		}
	}
	if len(args) == 3 {
		switch args[1] {
		case "=", "==":
			if args[0] == args[2] {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		case "!=":
			if args[0] != args[2] {
				return cmdResult{status: 0}
			}
			return cmdResult{status: 1}
		}
	}
	return cmdResult{status: 0}
}
