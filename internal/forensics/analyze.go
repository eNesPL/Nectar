package forensics

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxRecursionDepth = 5
	maxCmdBytes       = 64 * 1024
	maxDecodedBytes   = 16 * 1024
	maxSegments       = 128
)

var (
	// Wrapper commands whose quoted argument should be recursively analyzed.
	reShellWrapper = regexp.MustCompile(`(?i)(?:^|[\s/])(?:sh|bash|dash|ash|zsh|busybox\s+sh)\s+-[a-z]*c\s+`)
	reEvalWrapper  = regexp.MustCompile(`(?i)^eval\s+(.+)$`)
	reSuWrapper    = regexp.MustCompile(`(?i)\bsu\s+(?:-\s+|\S+\s+)*-[a-z]*c\s+`)
	reCmdSubst     = regexp.MustCompile(`\$\(([^()]{2,512})\)`)
	reBacktick     = regexp.MustCompile("`([^`]{2,512})`")

	// Obfuscation decoders (RE2, no backtracking).
	reBase64Pipe     = regexp.MustCompile(`(?i)\b(?:echo|printf)\s+(?:-[neE]+\s+)*["']?([A-Za-z0-9+/=_\s-]{8,})["']?\s*\|\s*(?:busybox\s+|openssl\s+(?:enc\s+)?)?base64\s+(?:-[a-zA-Z]*d[a-zA-Z]*|--decode|-D)`)
	reBase64HereStr  = regexp.MustCompile(`(?i)(?:busybox\s+)?base64\s+(?:-[a-zA-Z]*d[a-zA-Z]*|--decode|-D)\s*<<<\s*["']?([A-Za-z0-9+/=_-]{8,})["']?`)
	rePyBase64       = regexp.MustCompile(`(?i)b64decode\(\s*b?["']([A-Za-z0-9+/=_-]{8,})["']\s*\)`)
	reHexPipeXXD     = regexp.MustCompile(`(?i)\b(?:echo|printf)\s+(?:-[neE]+\s+)*["']?([0-9a-fA-F\s]{8,})["']?\s*\|\s*(?:busybox\s+)?xxd\s+(?:-[a-zA-Z]*r[a-zA-Z]*\s*(?:-[a-zA-Z]*p[a-zA-Z]*)?|-[a-zA-Z]*p[a-zA-Z]*\s+-[a-zA-Z]*r[a-zA-Z]*)`)
	reHexEscapes     = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){4,}`)

	// IOC extractors.
	reURL       = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp|sftp|stratum\+tcp|stratum\+ssl|stratum\+udp)://[^\s"'<>|;)]+`)
	reDevTCP    = regexp.MustCompile(`(?i)/dev/(?:tcp|udp)/([A-Za-z0-9._-]+)/(\d+)`)
	reIPv4      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reSSHKey    = regexp.MustCompile(`\b(?:ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]{16,}(?:\s+[A-Za-z0-9._@:+-]+)?`)
	reCronLine  = regexp.MustCompile(`(?:@reboot|@hourly|@daily|@weekly|@monthly|@yearly)\s+[^\n;"'|]+|(?:\*|[0-9*/,-]+)\s+(?:\*|[0-9*/,-]+)\s+(?:\*|[0-9*/,-]+)\s+(?:\*|[0-9*/,-]+)\s+(?:\*|[0-9*/,-]+)\s+[^\n;"'|]+`)
	reWalletXMR = regexp.MustCompile(`\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b`)
	reWalletBTC = regexp.MustCompile(`\b(?:bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b`)
	reWalletETH = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)

	// Intent detectors.
	reDownloadTool = regexp.MustCompile(`(?i)(?:^|[\s(])(?:sudo\s+)?(?:busybox\s+)?(?:curl|wget|tftp|fetch|lwp-download)\b`)
	reDownloadPy   = regexp.MustCompile(`(?i)\b(?:python3?|perl)\b.*\b(?:urllib|requests|http\.client|LWP::Simple|IO::Socket)\b`)
	reInstallCmd   = regexp.MustCompile(`(?i)^[(\s]*(?:[A-Za-z_][A-Za-z0-9_]*=[^\s]+\s+)*(?:sudo\s+)?(?:python3?\s+-m\s+)?(apt-get|apt|yum|dnf|apk|pip3?|npm|dpkg|zypper|pacman)\b(.*)$`)

	rePersistSSH    = regexp.MustCompile(`(?i)(?:authorized_keys|\bssh-(?:rsa|ed25519|dss)\b|\becdsa-sha2-nistp)`)
	rePersistWrite  = regexp.MustCompile(`(?i)(?:>>?|tee\b|sed\b|cp\b|mv\b|printf\b|echo\b)`)
	rePersistCron   = regexp.MustCompile(`(?i)(?:\bcrontab\b|/etc/cron|/var/spool/cron|/etc/rc\.local|\bsystemctl\s+enable\b|/etc/systemd/system)`)
	rePersistUser   = regexp.MustCompile(`(?i)^[(\s]*(?:sudo\s+)?(?:useradd|adduser|usermod|chpasswd|passwd)\b`)

	reMinerKw       = regexp.MustCompile(`(?i)\b(?:xmrig|xmr-stak|minerd|cpuminer|t-rex|lolminer|nbminer|nanominer|kinsing|kdevtmpfsi|cryptonight|randomx|moneroocean|supportxmr|nanopool|minexmr|f2pool|ethermine|nicehash|hashvault)\b|stratum\+(?:tcp|ssl|udp)://`)
	reMinerCPUProbe = regexp.MustCompile(`(?i)\b(?:nproc|lscpu|/proc/cpuinfo)\b`)
	reMinerCPUFlag  = regexp.MustCompile(`(?i)(?:-t|--threads)\s+\$?\(?nproc\)?`)

	reReconUser = regexp.MustCompile(`(?i)^[(\s]*(?:sudo\s+)?(?:id|whoami|who|w|last|groups)(?:\s|$)`)
	reReconSys  = regexp.MustCompile(`(?i)^[(\s]*(?:sudo\s+)?(?:uname|ps|ss|netstat|ifconfig|dmesg|ls|lsblk|df|free|arch|hostname|uptime)(?:\s|$)|^[(\s]*(?:sudo\s+)?ip\s+(?:addr|a|route|r|link)\b|/etc/os-release`)

	reCredHunt = regexp.MustCompile(`(?i)(?:/etc/shadow|/etc/gshadow|\.env\b|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|\bid_dsa\b|\.aws/credentials|\.aws/config|\.kube/config|\bkubeconfig\b|\.docker/config\.json|\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|secrets\.ya?ml|wp-config\.php)`)
	reHistory  = regexp.MustCompile(`(?i)^[(\s]*(?:sudo\s+)?history(?:\s|$)`)

	reLateral = regexp.MustCompile(`(?i)^[(\s]*(?:sudo\s+)?(?:ssh|scp|sftp|rsync|nc|ncat|netcat|socat|telnet|redis-cli|psql|mysql|mongosh|mongo|sqlcmd|winexe|psexec)(?:\s|$)`)

	reEvasion = regexp.MustCompile(`(?i)(?:history\s+-[a-z]*c|unset\s+HISTFILE|HISTFILE\s*=\s*/dev/null|HISTSIZE\s*=\s*0|HISTFILESIZE\s*=\s*0|rm\s+(?:-[a-zA-Z]+\s+)*/var/log|truncate\s+-s\s*0\s+/var/log|>\s*/var/log/|\bshred\b|touch\s+-r\s+)`)

	// DB query classifiers.
	rePGCopyProgram = regexp.MustCompile(`(?i)\bcopy\b.*\b(?:to|from)\s+program\b`)
	rePGCopyTo      = regexp.MustCompile(`(?i)\bcopy\b.*\bto\b`)
	rePGReadFunc    = regexp.MustCompile(`(?i)\b(?:pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export|create\s+extension|create\s+(?:or\s+replace\s+)?function\b.*\blanguage\b|alter\s+system)\b`)
	reSQLDrop       = regexp.MustCompile(`(?i)\b(?:drop\s+(?:database|table|schema)|truncate(?:\s+table)?)\b`)
	reSQLRansom     = regexp.MustCompile(`(?i)(?:read_?me|recover|ransom|bitcoin|btc_wallet|decrypt)`)
	reSQLSelectStar = regexp.MustCompile(`(?i)\bselect\s+\*\s+from\b`)
	reSQLSelectFrom = regexp.MustCompile(`(?i)\bselect\b.*\bfrom\b`)
	reSQLReconMeta  = regexp.MustCompile(`(?i)(?:version\(\)|@@version|information_schema|pg_catalog|pg_tables|pg_database|current_user|current_database\(\)|sys\.databases|sys\.tables|sys\.objects)`)
	reMySQLRCE      = regexp.MustCompile(`(?i)\b(?:into\s+outfile|into\s+dumpfile|load_file\s*\(|sys_exec|sys_eval|soname)\b`)
	reMongoRCE      = regexp.MustCompile(`(?i)(?:\$where|\bmapReduce\b|\$function|\$accumulator|\bsystem\.js\b|\beval\s*\()`)
	reMongoDrop     = regexp.MustCompile(`(?i)(?:\bdropDatabase\b|\bdropCollection\b|\.drop\s*\(|\bdeleteMany\b)`)
	reMongoDump     = regexp.MustCompile(`(?i)(?:\bfind\s*\(|\bfindOne\s*\(|"find"\s*:|\baggregate\s*\(|"aggregate"\s*:|\bmongodump\b|\bmongoexport\b)`)
	reMongoRecon    = regexp.MustCompile(`(?i)(?:\bhello\b|\bisMaster\b|\blistDatabases\b|\blistCollections\b|\bbuildInfo\b|\bserverStatus\b|\bhostInfo\b|\bwhatsmyuri\b|\busersInfo\b|\bshow\s+dbs\b|\bshow\s+collections\b)`)
	reESRCE         = regexp.MustCompile(`(?i)(?:script_fields|\bpainless\b|"script"\s*:|\bgroovy\b|\bmvel\b|_scripts)`)
	reESDrop        = regexp.MustCompile(`(?i)(?:\bdelete\s+/|_delete_by_query)`)
	reESDump        = regexp.MustCompile(`(?i)(?:_search|_scroll|_msearch|_export)`)
	reESRecon       = regexp.MustCompile(`(?i)(?:_cat/|_cluster/health|_cluster/state|_nodes|_mapping|_settings|^get\s+/\s*$|^/\s*$)`)
	reMSSQLRCE      = regexp.MustCompile(`(?i)\b(?:xp_cmdshell|sp_configure|sp_oacreate|sp_oamethod|openrowset|xp_regwrite|xp_dirtree)\b`)
	reRedisRCE      = regexp.MustCompile(`(?i)\b(?:config\s+set\s+(?:dir|dbfilename)|slaveof|replicaof|module\s+load|evalsha|eval|script\s+load)\b`)
	reRedisDrop     = regexp.MustCompile(`(?i)\b(?:flushall|flushdb|swapdb)\b`)
	reRedisDump     = regexp.MustCompile(`(?i)\b(?:bgsave|save|keys\s+\*|scan\b|get\s+|mget\s+|hgetall\b|dump\s+|lrange\b|smembers\b|zrange\b)`)
	reRedisRecon    = regexp.MustCompile(`(?i)\b(?:info\b|config\s+get\b|client\s+list\b|dbsize\b|command\b|ping\b|hello\b|cluster\s+nodes\b|role\b|memory\b)`)
)

// Analyze inspects a shell command string (including chained commands, subshells,
// and base64/hex obfuscated payloads) and returns deduplicated MITRE intents and IOCs.
func Analyze(cmd string) ([]Intent, IOCs) {
	if len(cmd) > maxCmdBytes {
		cmd = cmd[:maxCmdBytes]
	}

	var intents []Intent
	var iocs IOCs
	seenDecoded := make(map[string]struct{})
	seenIntents := make(map[string]struct{})

	minerContext := reMinerKw.MatchString(cmd) || reMinerCPUFlag.MatchString(cmd)
	analyzeRecursive(cmd, 0, minerContext, &intents, &iocs, seenDecoded, seenIntents)

	iocs = dedupIOCs(iocs)
	return intents, iocs
}

func analyzeRecursive(
	cmd string,
	depth int,
	parentMinerCtx bool,
	intents *[]Intent,
	iocs *IOCs,
	seenDecoded map[string]struct{},
	seenIntents map[string]struct{},
) {
	if depth > maxRecursionDepth {
		return
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return
	}
	if len(cmd) > maxCmdBytes {
		cmd = cmd[:maxCmdBytes]
	}

	minerCtx := parentMinerCtx || reMinerKw.MatchString(cmd) || reMinerCPUFlag.MatchString(cmd)

	// 1. Decode base64 and hex payloads across the full command before splitting
	// so pipelines like `echo <b64> | base64 -d | sh` stay intact.
	decoded := extractDecodedPayloads(cmd)
	for _, d := range decoded {
		if _, ok := seenDecoded[d]; ok {
			continue
		}
		seenDecoded[d] = struct{}{}
		iocs.DecodedBase64 = append(iocs.DecodedBase64, d)
		analyzeRecursive(d, depth+1, minerCtx, intents, iocs, seenDecoded, seenIntents)
	}

	// 2. Check command substitutions $(...) and `...`.
	for _, m := range reCmdSubst.FindAllStringSubmatch(cmd, 16) {
		if len(m) > 1 {
			analyzeRecursive(m[1], depth+1, minerCtx, intents, iocs, seenDecoded, seenIntents)
		}
	}
	for _, m := range reBacktick.FindAllStringSubmatch(cmd, 16) {
		if len(m) > 1 {
			analyzeRecursive(m[1], depth+1, minerCtx, intents, iocs, seenDecoded, seenIntents)
		}
	}

	// 3. Split chained commands safely respecting quotes.
	segments := splitShellChain(cmd)
	if len(segments) > maxSegments {
		segments = segments[:maxSegments]
	}

	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}

		// Check wrapper commands: sh -c "...", bash -c '...', eval ..., su -c ...
		if inner, ok := extractWrappedCmd(seg); ok {
			analyzeRecursive(inner, depth+1, minerCtx, intents, iocs, seenDecoded, seenIntents)
		}

		analyzeSegment(seg, minerCtx, intents, iocs, seenIntents)
	}
}

func analyzeSegment(
	seg string,
	minerCtx bool,
	intents *[]Intent,
	iocs *IOCs,
	seenIntents map[string]struct{},
) {
	ev := truncate(seg, 200)

	// Extract IOCs from segment.
	extractIOCsFromSegment(seg, minerCtx, iocs)

	// Evasion (check before history cred_hunt so `history -c` isn't mislabeled).
	if reEvasion.MatchString(seg) {
		addIntent(intents, seenIntents, Intent{
			Name:     "evasion",
			Category: "evasion",
			MITRE:    "T1070",
			Evidence: ev,
		})
	}

	// Download attempt.
	if reDownloadTool.MatchString(seg) || reDownloadPy.MatchString(seg) || reDevTCP.MatchString(seg) {
		detail := ""
		if u := reURL.FindString(seg); u != "" {
			detail = u
		} else if m := reDevTCP.FindStringSubmatch(seg); len(m) == 3 {
			detail = m[1] + ":" + m[2]
		}
		addIntent(intents, seenIntents, Intent{
			Name:     "download_attempt",
			Category: "download",
			MITRE:    "T1105",
			Evidence: ev,
			Detail:   detail,
		})
	}

	// Install attempt.
	if m := reInstallCmd.FindStringSubmatch(seg); len(m) == 3 {
		tool := strings.ToLower(m[1])
		pkgs := extractPackages(tool, m[2])
		if len(pkgs) > 0 || isInstallAction(tool, m[2]) {
			iocs.Packages = append(iocs.Packages, pkgs...)
			addIntent(intents, seenIntents, Intent{
				Name:     "install_attempt",
				Category: "install",
				MITRE:    "T1072",
				Evidence: ev,
				Detail:   strings.Join(pkgs, ", "),
			})
		}
	}

	// Persistence attempt.
	if rePersistSSH.MatchString(seg) && (rePersistWrite.MatchString(seg) || reSSHKey.MatchString(seg)) {
		addIntent(intents, seenIntents, Intent{
			Name:     "persistence_attempt",
			Category: "persistence",
			MITRE:    "T1098.004",
			Evidence: ev,
			Detail:   "authorized_keys",
		})
	}
	if rePersistCron.MatchString(seg) {
		addIntent(intents, seenIntents, Intent{
			Name:     "persistence_attempt",
			Category: "persistence",
			MITRE:    "T1053",
			Evidence: ev,
		})
	}
	if rePersistUser.MatchString(seg) {
		addIntent(intents, seenIntents, Intent{
			Name:     "persistence_attempt",
			Category: "persistence",
			MITRE:    "T1098.004",
			Evidence: ev,
		})
	}

	// Crypto miner attempt.
	segMiner := reMinerKw.MatchString(seg) || reMinerCPUFlag.MatchString(seg)
	segWallet := reWalletXMR.MatchString(seg) || (minerCtx && (reWalletBTC.MatchString(seg) || reWalletETH.MatchString(seg)))
	segCPUProbe := reMinerCPUProbe.MatchString(seg) && minerCtx
	if segMiner || segWallet || segCPUProbe {
		addIntent(intents, seenIntents, Intent{
			Name:     "crypto_miner_attempt",
			Category: "miner",
			MITRE:    "T1496",
			Evidence: ev,
		})
	}

	// Credential hunt.
	if reCredHunt.MatchString(seg) || (reHistory.MatchString(seg) && !reEvasion.MatchString(seg)) {
		addIntent(intents, seenIntents, Intent{
			Name:     "cred_hunt",
			Category: "cred_hunt",
			MITRE:    "T1552",
			Evidence: ev,
		})
	}

	// Lateral movement.
	if reLateral.MatchString(seg) {
		addIntent(intents, seenIntents, Intent{
			Name:     "lateral",
			Category: "lateral",
			MITRE:    "T1021",
			Evidence: ev,
		})
	}

	// Recon.
	if reReconUser.MatchString(seg) {
		addIntent(intents, seenIntents, Intent{
			Name:     "recon",
			Category: "recon",
			MITRE:    "T1033",
			Evidence: ev,
		})
	} else if reReconSys.MatchString(seg) {
		addIntent(intents, seenIntents, Intent{
			Name:     "recon",
			Category: "recon",
			MITRE:    "T1082",
			Evidence: ev,
		})
	}
}

func extractIOCsFromSegment(seg string, minerCtx bool, iocs *IOCs) {
	// URLs, domains, and embedded IPs.
	for _, rawURL := range reURL.FindAllString(seg, 16) {
		cleaned := strings.TrimRight(rawURL, ".,;:\"')")
		iocs.URLs = append(iocs.URLs, cleaned)
		if u, err := url.Parse(cleaned); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			if ip := net.ParseIP(host); ip != nil {
				iocs.IPs = append(iocs.IPs, ip.String())
			} else if strings.Contains(host, ".") {
				iocs.Domains = append(iocs.Domains, strings.ToLower(host))
			}
		}
	}

	// /dev/tcp/<host>/<port>
	for _, m := range reDevTCP.FindAllStringSubmatch(seg, 8) {
		host := m[1]
		if ip := net.ParseIP(host); ip != nil {
			iocs.IPs = append(iocs.IPs, ip.String())
		} else if strings.Contains(host, ".") {
			iocs.Domains = append(iocs.Domains, strings.ToLower(host))
		}
	}

	// Standalone IPv4 addresses.
	for _, candidate := range reIPv4.FindAllString(seg, 16) {
		if ip := net.ParseIP(candidate); ip != nil && ip.To4() != nil {
			iocs.IPs = append(iocs.IPs, candidate)
		}
	}

	// SSH public keys.
	for _, k := range reSSHKey.FindAllString(seg, 8) {
		iocs.SSHKeys = append(iocs.SSHKeys, strings.TrimSpace(k))
	}

	// Cron entries.
	if rePersistCron.MatchString(seg) || strings.Contains(seg, "@reboot") || reCronLine.MatchString(seg) {
		for _, c := range reCronLine.FindAllString(seg, 8) {
			trimmed := strings.TrimSpace(c)
			if trimmed != "" && looksLikeCronEntry(trimmed) {
				iocs.CronEntries = append(iocs.CronEntries, trimmed)
			}
		}
	}

	// Crypto wallets.
	for _, w := range reWalletXMR.FindAllString(seg, 8) {
		iocs.Wallets = append(iocs.Wallets, w)
	}
	if minerCtx {
		for _, w := range reWalletBTC.FindAllString(seg, 8) {
			iocs.Wallets = append(iocs.Wallets, w)
		}
		for _, w := range reWalletETH.FindAllString(seg, 8) {
			iocs.Wallets = append(iocs.Wallets, w)
		}
	}
}

func looksLikeCronEntry(s string) bool {
	if strings.HasPrefix(s, "@") {
		return true
	}
	fields := strings.Fields(s)
	if len(fields) < 6 {
		return false
	}
	for i := 0; i < 5; i++ {
		if !isCronField(fields[i]) {
			return false
		}
	}
	return true
}

func isCronField(f string) bool {
	if f == "" {
		return false
	}
	for _, r := range f {
		if !((r >= '0' && r <= '9') || r == '*' || r == '/' || r == '-' || r == ',') {
			return false
		}
	}
	return true
}

func isInstallAction(tool, args string) bool {
	lower := strings.ToLower(args)
	switch tool {
	case "apt", "apt-get", "yum", "dnf", "pip", "pip3", "npm", "zypper":
		return strings.Contains(lower, "install") || strings.Contains(lower, "reinstall")
	case "apk":
		return strings.Contains(lower, "add")
	case "dpkg":
		return strings.Contains(lower, "-i") || strings.Contains(lower, "--install")
	case "pacman":
		return strings.Contains(lower, "-s")
	}
	return false
}

func extractPackages(tool, rawArgs string) []string {
	tokens := tokenizeSimple(rawArgs)
	if len(tokens) == 0 {
		return nil
	}

	skipNext := false
	inInstall := tool == "dpkg" && (strings.Contains(rawArgs, "-i") || strings.Contains(rawArgs, "--install"))
	if tool == "pacman" && strings.Contains(rawArgs, "-S") {
		inInstall = true
	}

	var pkgs []string
	for _, tok := range tokens {
		if skipNext {
			skipNext = false
			continue
		}
		lower := strings.ToLower(tok)

		// Flags that take a following argument.
		switch lower {
		case "-o", "-t", "-c", "-r", "--requirement", "--target-release", "--cache-dir", "-f", "--file", "--prefix", "--index-url", "-i":
			if tool != "dpkg" {
				skipNext = true
				continue
			}
			inInstall = true
			continue
		}

		// Ignore flags.
		if strings.HasPrefix(tok, "-") {
			if tool == "dpkg" && lower == "--install" {
				inInstall = true
			}
			if tool == "pacman" && strings.HasPrefix(tok, "-S") {
				inInstall = true
			}
			continue
		}

		// Subcommands / verbs.
		switch lower {
		case "install", "reinstall", "add", "build-dep":
			inInstall = true
			continue
		case "update", "upgrade", "dist-upgrade", "full-upgrade", "clean", "autoclean", "autoremove",
			"remove", "purge", "uninstall", "search", "show", "list", "info", "cache", "check", "del":
			inInstall = false
			continue
		}

		if !inInstall {
			continue
		}

		clean := strings.Trim(tok, `"'`)
		if clean == "" || strings.HasPrefix(clean, "$") || strings.Contains(clean, "/") && tool != "dpkg" {
			continue
		}
		pkgs = append(pkgs, clean)
	}
	return pkgs
}

func tokenizeSimple(s string) []string {
	var out []string
	var buf strings.Builder
	var quote rune
	escaped := false

	for _, r := range s {
		if escaped {
			buf.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				buf.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			if buf.Len() > 0 {
				out = append(out, buf.String())
				buf.Reset()
			}
			continue
		}
		buf.WriteRune(r)
	}
	if buf.Len() > 0 {
		out = append(out, buf.String())
	}
	return out
}

func extractDecodedPayloads(cmd string) []string {
	var out []string

	// Base64 patterns.
	for _, re := range []*regexp.Regexp{reBase64Pipe, reBase64HereStr, rePyBase64} {
		for _, m := range re.FindAllStringSubmatch(cmd, 8) {
			if len(m) < 2 {
				continue
			}
			if dec, ok := tryDecodeBase64(m[1]); ok {
				out = append(out, dec)
			}
		}
	}

	// Hex via xxd -r -p.
	for _, m := range reHexPipeXXD.FindAllStringSubmatch(cmd, 8) {
		if len(m) < 2 {
			continue
		}
		if dec, ok := tryDecodeHex(m[1]); ok {
			out = append(out, dec)
		}
	}

	// Hex escape sequences \x63\x75\x72\x6c...
	for _, m := range reHexEscapes.FindAllString(cmd, 8) {
		cleaned := strings.ReplaceAll(m, `\x`, "")
		if dec, ok := tryDecodeHex(cleaned); ok {
			out = append(out, dec)
		}
	}

	return out
}

func tryDecodeBase64(s string) (string, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if len(cleaned) < 4 {
		return "", false
	}
	if len(cleaned) > maxDecodedBytes*2 {
		cleaned = cleaned[:maxDecodedBytes*2]
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		b, err := enc.DecodeString(cleaned)
		if err != nil || len(b) < 4 {
			continue
		}
		if len(b) > maxDecodedBytes {
			b = b[:maxDecodedBytes]
		}
		if isMostlyPrintable(b) {
			return strings.TrimSpace(string(b)), true
		}
	}
	return "", false
}

func tryDecodeHex(s string) (string, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if len(cleaned) < 8 || len(cleaned)%2 != 0 {
		return "", false
	}
	if len(cleaned) > maxDecodedBytes*2 {
		cleaned = cleaned[:maxDecodedBytes*2]
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) < 4 {
		return "", false
	}
	if isMostlyPrintable(b) {
		return strings.TrimSpace(string(b)), true
	}
	return "", false
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n' || c >= 0x80 {
			printable++
		}
	}
	return printable*100 >= len(b)*85
}

func splitShellChain(cmd string) []string {
	var parts []string
	var buf strings.Builder
	var quote rune
	escaped := false

	flush := func() {
		if s := strings.TrimSpace(buf.String()); s != "" {
			parts = append(parts, s)
		}
		buf.Reset()
	}

	n := len(cmd)
	for i := 0; i < n; i++ {
		c := cmd[i]
		if escaped {
			buf.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			buf.WriteByte(c)
			escaped = true
			continue
		}
		if quote != 0 {
			buf.WriteByte(c)
			if rune(c) == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = rune(c)
			buf.WriteByte(c)
			continue
		}
		if c == ';' || c == '\n' || c == '\r' {
			flush()
			continue
		}
		if c == '&' && i+1 < n && cmd[i+1] == '&' {
			flush()
			i++
			continue
		}
		if c == '|' {
			flush()
			if i+1 < n && cmd[i+1] == '|' {
				i++
			}
			continue
		}
		buf.WriteByte(c)
	}
	flush()
	return parts
}

func extractWrappedCmd(seg string) (string, bool) {
	if loc := reShellWrapper.FindStringIndex(seg); loc != nil {
		rest := strings.TrimSpace(seg[loc[1]:])
		if rest != "" {
			return unquote(rest), true
		}
	}
	if loc := reSuWrapper.FindStringIndex(seg); loc != nil {
		rest := strings.TrimSpace(seg[loc[1]:])
		if rest != "" {
			return unquote(rest), true
		}
	}
	if m := reEvalWrapper.FindStringSubmatch(seg); len(m) == 2 {
		rest := strings.TrimSpace(m[1])
		if rest != "" {
			return unquote(rest), true
		}
	}
	return "", false
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func addIntent(intents *[]Intent, seen map[string]struct{}, it Intent) {
	key := it.Name + "|" + it.MITRE + "|" + it.Detail
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}
	*intents = append(*intents, it)
}

func dedupIOCs(in IOCs) IOCs {
	return IOCs{
		URLs:          dedupSlice(in.URLs),
		Domains:       dedupSlice(in.Domains),
		IPs:           dedupSlice(in.IPs),
		Packages:      dedupSlice(in.Packages),
		SSHKeys:       dedupSlice(in.SSHKeys),
		CronEntries:   dedupSlice(in.CronEntries),
		DecodedBase64: dedupSlice(in.DecodedBase64),
		Wallets:       dedupSlice(in.Wallets),
	}
}

func dedupSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// Category returns the highest-severity command category matching nectar_ssh_commands_total.
func Category(intents []Intent) string {
	priority := map[string]int{
		"miner":       8,
		"persistence": 7,
		"evasion":     6,
		"lateral":     5,
		"download":    4,
		"install":     3,
		"cred_hunt":   2,
		"recon":       1,
	}
	best := "other"
	bestScore := 0
	for _, it := range intents {
		if score, ok := priority[it.Category]; ok && score > bestScore {
			bestScore = score
			best = it.Category
		}
	}
	return best
}

// ClassifyQuery classifies a database query into recon|dump|rce|ransom|drop|other
// and returns matching MITRE ATT&CK intents (T1005, T1059, T1485, T1082).
func ClassifyQuery(engine, query string) (string, []Intent) {
	eng := strings.ToLower(strings.TrimSpace(engine))
	q := strings.TrimSpace(query)
	if q == "" {
		return "other", nil
	}
	if len(q) > maxCmdBytes {
		q = q[:maxCmdBytes]
	}
	ev := truncate(q, 200)

	var intents []Intent
	seen := make(map[string]struct{})
	add := func(name, cat, mitre string) {
		addIntent(&intents, seen, Intent{
			Name:     name,
			Category: cat,
			MITRE:    mitre,
			Evidence: ev,
		})
	}

	switch eng {
	case "redis":
		if reRedisRCE.MatchString(q) {
			add("db_rce", "rce", "T1059")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reRedisDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if reRedisDump.MatchString(q) {
			add("db_exfil", "dump", "T1005")
		}
		if reRedisRecon.MatchString(q) {
			add("db_recon", "recon", "T1082")
		}

	case "postgres", "postgresql", "pg":
		if rePGCopyProgram.MatchString(q) || rePGReadFunc.MatchString(q) {
			add("db_rce", "rce", "T1059")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reSQLDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if strings.Contains(strings.ToLower(q), "pg_dump") || (rePGCopyTo.MatchString(q) && !rePGCopyProgram.MatchString(q)) ||
			reSQLSelectStar.MatchString(q) || (reSQLSelectFrom.MatchString(q) && !reSQLReconMeta.MatchString(q)) {
			add("db_exfil", "dump", "T1005")
		}
		if reSQLReconMeta.MatchString(q) || strings.HasPrefix(q, `\l`) || strings.HasPrefix(q, `\dt`) || strings.HasPrefix(q, `\du`) || strings.HasPrefix(strings.ToUpper(q), "SHOW ") {
			add("db_recon", "recon", "T1082")
		}

	case "mysql", "mariadb":
		if reMySQLRCE.MatchString(q) {
			add("db_rce", "rce", "T1059")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reSQLDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if strings.Contains(strings.ToLower(q), "mysqldump") || strings.Contains(strings.ToLower(q), "mysql.user") ||
			reSQLSelectStar.MatchString(q) || (reSQLSelectFrom.MatchString(q) && !reSQLReconMeta.MatchString(q)) {
			add("db_exfil", "dump", "T1005")
		}
		upper := strings.ToUpper(q)
		if reSQLReconMeta.MatchString(q) || strings.HasPrefix(upper, "SHOW ") || strings.HasPrefix(upper, "DESCRIBE") ||
			strings.HasPrefix(upper, "DESC ") || strings.HasPrefix(upper, "EXPLAIN ") || strings.HasPrefix(upper, "USE ") {
			add("db_recon", "recon", "T1082")
		}

	case "mongodb", "mongo":
		if reMongoRCE.MatchString(q) {
			add("db_rce", "rce", "T1059")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reMongoDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if reMongoDump.MatchString(q) {
			add("db_exfil", "dump", "T1005")
		}
		if reMongoRecon.MatchString(q) {
			add("db_recon", "recon", "T1082")
		}

	case "elasticsearch", "es":
		if reESRCE.MatchString(q) {
			add("db_rce", "rce", "T1059")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reESDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if reESDump.MatchString(q) {
			add("db_exfil", "dump", "T1005")
		}
		if reESRecon.MatchString(q) {
			add("db_recon", "recon", "T1082")
		}

	case "mssql", "sqlserver":
		if reMSSQLRCE.MatchString(q) {
			add("db_rce", "rce", "T1059")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reSQLDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if strings.Contains(strings.ToLower(q), "backup database") || strings.Contains(strings.ToLower(q), "syslogins") ||
			reSQLSelectStar.MatchString(q) || (reSQLSelectFrom.MatchString(q) && !reSQLReconMeta.MatchString(q)) {
			add("db_exfil", "dump", "T1005")
		}
		if reSQLReconMeta.MatchString(q) || strings.HasPrefix(strings.ToLower(q), "sp_help") ||
			strings.HasPrefix(strings.ToLower(q), "sp_databases") || strings.HasPrefix(strings.ToLower(q), "sp_tables") {
			add("db_recon", "recon", "T1082")
		}

	default:
		if reSQLDrop.MatchString(q) {
			add("db_drop", "drop", "T1485")
		}
		if reSQLRansom.MatchString(q) {
			add("db_ransom", "ransom", "T1485")
		}
		if reSQLSelectStar.MatchString(q) {
			add("db_exfil", "dump", "T1005")
		}
	}

	priority := map[string]int{
		"rce":    5,
		"ransom": 4,
		"drop":   3,
		"dump":   2,
		"recon":  1,
	}
	best := "other"
	bestScore := 0
	for _, it := range intents {
		if score, ok := priority[it.Category]; ok && score > bestScore {
			bestScore = score
			best = it.Category
		}
	}
	return best, intents
}
