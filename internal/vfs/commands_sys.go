package vfs

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

func (s *Session) cmdUname(args []string) cmdResult {
	fields := strings.Fields(s.uname)
	sys := "Linux"
	node := s.hostname
	rel := "6.5.0-28-generic"
	arch := "x86_64"
	if len(fields) >= 1 {
		sys = fields[0]
	}
	if len(fields) >= 2 {
		node = fields[1]
	}
	if len(fields) >= 3 {
		rel = fields[2]
	}
	if len(fields) >= 2 {
		for i := len(fields) - 1; i >= 3; i-- {
			if fields[i] == "x86_64" || fields[i] == "aarch64" || fields[i] == "mips" || fields[i] == "armv7l" {
				arch = fields[i]
				break
			}
		}
	}
	if len(args) == 0 {
		return okOut(sys + "\n")
	}
	for _, a := range args {
		switch a {
		case "-a", "--all":
			return okOut(s.uname + "\n")
		case "-r", "--kernel-release":
			return okOut(rel + "\n")
		case "-n", "--nodename":
			return okOut(node + "\n")
		case "-s", "--kernel-name":
			return okOut(sys + "\n")
		case "-m", "-p", "--machine":
			return okOut(arch + "\n")
		case "-o", "--operating-system":
			return okOut("GNU/Linux\n")
		}
	}
	return okOut(s.uname + "\n")
}

func (s *Session) cmdID() cmdResult {
	if s.user == "root" {
		return okOut("uid=0(root) gid=0(root) groups=0(root)\n")
	}
	if s.user == "deploy" {
		return okOut("uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),4(adm),27(sudo),998(docker)\n")
	}
	return okOut(fmt.Sprintf("uid=1001(%s) gid=1001(%s) groups=1001(%s)\n", s.user, s.user, s.user))
}

func (s *Session) cmdHostname(args []string) cmdResult {
	for _, a := range args {
		switch a {
		case "-f", "--fqdn":
			return okOut(s.hostname + "." + s.domain + "\n")
		case "-i", "--ip-address":
			return okOut("10.24.4.15\n")
		case "-s", "--short":
			return okOut(s.hostname + "\n")
		}
	}
	return okOut(s.hostname + "\n")
}

func (s *Session) cmdUptime() cmdResult {
	up := time.Since(s.bootTime)
	if up < time.Minute {
		up = 38*24*time.Hour + 4*time.Hour + 17*time.Minute
	}
	days := int(up.Hours()) / 24
	hrs := int(up.Hours()) % 24
	mins := int(up.Minutes()) % 60
	now := time.Now().UTC().Format("15:04:05")
	return okOut(fmt.Sprintf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.42, 0.37, 0.31\n", now, days, hrs, mins))
}

func (s *Session) cmdDate(args []string) cmdResult {
	now := time.Now().UTC()
	for _, a := range args {
		if strings.HasPrefix(a, "+") {
			fmtStr := a[1:]
			fmtStr = strings.ReplaceAll(fmtStr, "%Y", now.Format("2006"))
			fmtStr = strings.ReplaceAll(fmtStr, "%m", now.Format("01"))
			fmtStr = strings.ReplaceAll(fmtStr, "%d", now.Format("02"))
			fmtStr = strings.ReplaceAll(fmtStr, "%H", now.Format("15"))
			fmtStr = strings.ReplaceAll(fmtStr, "%M", now.Format("04"))
			fmtStr = strings.ReplaceAll(fmtStr, "%S", now.Format("05"))
			fmtStr = strings.ReplaceAll(fmtStr, "%s", fmt.Sprintf("%d", now.Unix()))
			return okOut(fmtStr + "\n")
		}
	}
	return okOut(now.Format("Mon Jan _2 15:04:05 UTC 2006") + "\n")
}

func (s *Session) cmdPS(args []string) cmdResult {
	_ = args
	out := strings.Join([]string{
		"USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
		"root           1  0.0  0.1 168940 12480 ?        Ss   Nov02   0:42 /sbin/init",
		"root         412  0.0  0.2  74128 19400 ?        Ss   Nov02   1:18 /lib/systemd/systemd-journald",
		"syslog       688  0.0  0.0 222400  5820 ?        Ssl  Nov02   0:54 /usr/sbin/rsyslogd -n -iNONE",
		"root         944  0.0  0.0  15428  9120 ?        Ss   Nov02   0:11 sshd: /usr/sbin/sshd -D [listener]",
		"redis       1204  0.3  0.8 184210 132400 ?       Ssl  Nov02  18:44 /usr/bin/redis-server 0.0.0.0:6379",
		"postgres    1318  0.4  1.4 312800 228100 ?       Ss   Nov02  24:09 /usr/lib/postgresql/15/bin/postgres -D /var/lib/postgresql/15/main",
		"root        1488  0.2  0.6 1422800 98200 ?       Ssl  Nov02  12:31 /usr/bin/dockerd -H fd://",
		"deploy      1820  0.8  1.1 982400 184000 ?       Sl   Nov02  41:05 /usr/local/bin/node /opt/app/server.js",
		fmt.Sprintf("%-8s    2104  0.0  0.0  18240  5120 pts/0    Ss   12:04   0:00 -bash", s.user),
		fmt.Sprintf("%-8s    2148  0.0  0.0  11420  3840 pts/0    R+   12:05   0:00 ps aux", s.user),
		"",
	}, "\n")
	return okOut(out)
}

func (s *Session) cmdEnv(name string, args []string) cmdResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name == "printenv" && len(args) > 0 {
		if v, ok := s.env[args[0]]; ok {
			return okOut(v + "\n")
		}
		return cmdResult{status: 1}
	}
	keys := make([]string, 0, len(s.env))
	for k := range s.env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, s.env[k])
	}
	return okOut(b.String())
}

func (s *Session) cmdExport(args []string) cmdResult {
	if len(args) == 0 {
		return s.cmdEnv("env", nil)
	}
	for _, a := range args {
		if a == "-p" {
			return s.cmdEnv("env", nil)
		}
		if k, v, ok := strings.Cut(a, "="); ok && k != "" {
			s.setEnv(k, v)
		}
	}
	return cmdResult{status: 0}
}

func (s *Session) cmdHistory(args []string) cmdResult {
	for _, a := range args {
		if a == "-c" {
			s.mu.Lock()
			s.history = nil
			s.mu.Unlock()
			return cmdResult{status: 0}
		}
	}
	hist := s.History()
	var b strings.Builder
	for i, h := range hist {
		fmt.Fprintf(&b, "%5d  %s\n", i+1, h)
	}
	return okOut(b.String())
}

func (s *Session) cmdDmesg() cmdResult {
	out := strings.Join([]string{
		fmt.Sprintf("[    0.000000] Linux version %s (gcc 11.4.0)", s.kernelRelease()),
		"[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz root=UUID=8f4a21c0-3d91-4f2e-9a18-c0198a33e101 ro quiet",
		"[    0.214812] smp: Bringing up secondary CPUs ...",
		"[    0.228940] smp: Brought up 1 node, 4 CPUs",
		"[    1.104218] EXT4-fs (nvme0n1p1): mounted filesystem with ordered data mode",
		fmt.Sprintf("[    2.412890] systemd[1]: Set hostname to <%s>.", s.hostname),
		"[    3.884210] eth0: Link is Up - 10Gbps/Full - flow control off",
		"[    4.912044] audit: type=1400 apparmor=\"STATUS\" operation=\"profile_load\" name=\"docker-default\"",
		"",
	}, "\n")
	return okOut(out)
}

func (s *Session) cmdNetstat(name string, args []string) cmdResult {
	_ = args
	if name == "ss" {
		return okOut(strings.Join([]string{
			"Netid  State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process",
			"tcp    LISTEN  0       128      0.0.0.0:22            0.0.0.0:*          users:((\"sshd\",pid=944,fd=3))",
			"tcp    LISTEN  0       511      0.0.0.0:80            0.0.0.0:*          users:((\"nginx\",pid=1102,fd=6))",
			"tcp    LISTEN  0       511      0.0.0.0:443           0.0.0.0:*          users:((\"nginx\",pid=1102,fd=7))",
			"tcp    LISTEN  0       511      0.0.0.0:6379          0.0.0.0:*          users:((\"redis-server\",pid=1204,fd=6))",
			"tcp    LISTEN  0       244      0.0.0.0:5432          0.0.0.0:*          users:((\"postgres\",pid=1318,fd=5))",
			"tcp    LISTEN  0       4096     127.0.0.1:8200        0.0.0.0:*          users:((\"vault\",pid=1402,fd=9))",
			"tcp    LISTEN  0       128      [::]:22               [::]:*             users:((\"sshd\",pid=944,fd=4))",
			"",
		}, "\n"))
	}
	return okOut(strings.Join([]string{
		"Active Internet connections (only servers)",
		"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
		"tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      944/sshd: /usr/sbin",
		"tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1102/nginx: master",
		"tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      1102/nginx: master",
		"tcp        0      0 0.0.0.0:6379            0.0.0.0:*               LISTEN      1204/redis-server",
		"tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      1318/postgres",
		"tcp6       0      0 :::22                   :::*                    LISTEN      944/sshd: /usr/sbin",
		"",
	}, "\n"))
}

func (s *Session) cmdNetwork(name string, args []string) cmdResult {
	if name == "ip" && len(args) > 0 && (args[0] == "r" || args[0] == "route") {
		return okOut("default via 10.24.4.1 dev eth0 proto static\n10.24.4.0/24 dev eth0 proto kernel scope link src 10.24.4.15\n172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n")
	}
	if name == "ifconfig" {
		return okOut(strings.Join([]string{
			"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500",
			"        inet 10.24.4.15  netmask 255.255.255.0  broadcast 10.24.4.255",
			"        inet6 fe80::216:3eff:fe4a:9c21  prefixlen 64  scopeid 0x20<link>",
			"        ether 00:16:3e:4a:9c:21  txqueuelen 1000  (Ethernet)",
			"",
			"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536",
			"        inet 127.0.0.1  netmask 255.0.0.0",
			"",
		}, "\n"))
	}
	return okOut(strings.Join([]string{
		"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000",
		"    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00",
		"    inet 127.0.0.1/8 scope host lo",
		"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000",
		"    link/ether 00:16:3e:4a:9c:21 brd ff:ff:ff:ff:ff:ff",
		"    inet 10.24.4.15/24 brd 10.24.4.255 scope global eth0",
		"3: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default",
		"    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff",
		"    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0",
		"",
	}, "\n"))
}

func (s *Session) cmdDF(args []string) cmdResult {
	_ = args
	return okOut(strings.Join([]string{
		"Filesystem      Size  Used Avail Use% Mounted on",
		"/dev/nvme0n1p1   98G   34G   60G  37% /",
		"tmpfs           7.9G     0  7.9G   0% /dev/shm",
		"tmpfs           1.6G  1.4M  1.6G   1% /run",
		"/dev/nvme0n1p15 105M  6.1M   99M   6% /boot/efi",
		"",
	}, "\n"))
}

func (s *Session) cmdFree(args []string) cmdResult {
	human := false
	for _, a := range args {
		if strings.Contains(a, "h") {
			human = true
		}
	}
	if human {
		return okOut(strings.Join([]string{
			"               total        used        free      shared  buff/cache   available",
			"Mem:            15Gi       4.2Gi       6.1Gi       112Mi       5.3Gi        11Gi",
			"Swap:          2.0Gi          0B       2.0Gi",
			"",
		}, "\n"))
	}
	return okOut(strings.Join([]string{
		"               total        used        free      shared  buff/cache   available",
		"Mem:           16000        4312        6262         112        5426       11564",
		"Swap:           2048           0        2048",
		"",
	}, "\n"))
}

func (s *Session) cmdLscpu() cmdResult {
	if s.vfsProfile == "router" {
		return okOut("Architecture:        mips\nCPU(s):              2\nModel name:          MIPS 1004Kc V2.15\n")
	}
	return okOut(strings.Join([]string{
		"Architecture:                    x86_64",
		"CPU op-mode(s):                  32-bit, 64-bit",
		"CPU(s):                          4",
		"Vendor ID:                       GenuineIntel",
		"Model name:                      Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz",
		"Thread(s) per core:              2",
		"Core(s) per socket:              2",
		"L3 cache:                        54 MiB",
		"",
	}, "\n"))
}

func (s *Session) cmdWho(name string) cmdResult {
	now := time.Now().UTC().Format("2006-01-02 15:04")
	if name == "w" {
		return okOut(fmt.Sprintf("%s\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n%-8s pts/0    10.24.18.11      12:04    0.00s  0.02s  0.00s w\n",
			strings.TrimSpace(s.cmdUptime().out), s.user))
	}
	return okOut(fmt.Sprintf("%-8s pts/0        %s (10.24.18.11)\n", s.user, now))
}

func (s *Session) cmdLast() cmdResult {
	now := time.Now().UTC()
	return okOut(fmt.Sprintf(
		"%-8s pts/0        10.24.18.11      %s   still logged in\n"+
			"deploy   pts/0        10.24.4.9        %s - %s  (00:14)\n"+
			"reboot   system boot  %s %s\n\n"+
			"wtmp begins %s\n",
		s.user, now.Format("Mon Jan _2 15:04"),
		now.Add(-26*time.Hour).Format("Mon Jan _2 15:04"), now.Add(-25*time.Hour-46*time.Minute).Format("15:04"),
		s.kernelRelease(), s.bootTime.Format("Mon Jan _2 15:04"),
		s.bootTime.Format("Mon Jan _2 15:04:05 2006"),
	))
}

func (s *Session) cmdSudo(args []string, stdin string, hasStdin bool, stdinTok core.TokenCounts, depth int) cmdResult {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-l" {
			return okOut(fmt.Sprintf("User %s may run the following commands on %s:\n    (ALL : ALL) NOPASSWD: ALL\n", s.user, s.hostname))
		}
		if a == "-u" && i+1 < len(args) {
			i += 2
			continue
		}
		if a == "-S" || a == "-n" || a == "-E" || a == "-H" || a == "--" {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return errOut("usage: sudo command [args...]\n", 1)
	}
	return s.execSingle(parsedCmd{args: args[i:]}, stdin, hasStdin, stdinTok, depth)
}

func (s *Session) cmdGit(args []string) cmdResult {
	if len(args) == 0 {
		return errOut("usage: git <command> [<args>]\n", 1)
	}
	switch args[0] {
	case "status":
		return okOut("On branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n")
	case "branch":
		return okOut("* main\n  release/v3.4\n")
	case "remote":
		return okOut(fmt.Sprintf("origin\tgit@gitlab.%s:platform/app-core.git (fetch)\norigin\tgit@gitlab.%s:platform/app-core.git (push)\n", s.domain, s.domain))
	case "config":
		return okOut(fmt.Sprintf("user.name=deploy-bot\nuser.email=deploy@%s\nremote.origin.url=git@gitlab.%s:platform/app-core.git\n", s.domain, s.domain))
	case "log":
		mac := s.sessionMAC("gitlog", s.hostname)
		h1 := hex.EncodeToString(mac[:20])
		h2 := hex.EncodeToString(mac[12:]) + hex.EncodeToString(mac[:8])
		return okOut(fmt.Sprintf(
			"commit %s\nAuthor: Release Bot <deploy@%s>\nDate:   %s\n\n    chore(config): rotate vault lease references in /opt/app/.env\n\n"+
				"commit %s\nAuthor: SRE OnCall <sre@%s>\nDate:   %s\n\n    docs: update migration checklist in notes.md for redis/postgres cutover\n",
			h1, s.domain, s.bootTime.Add(50*time.Hour).Format("Mon Jan _2 15:04:05 2006 +0000"),
			h2, s.domain, s.bootTime.Add(30*time.Hour).Format("Mon Jan _2 15:04:05 2006 +0000"),
		))
	default:
		return errOut(fmt.Sprintf("git: '%s' is not a git command.\n", args[0]), 1)
	}
}

func (s *Session) cmdHelp() cmdResult {
	return okOut("GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nBuilt-in commands: cd, pwd, ls, cat, head, tail, find, grep, wc, echo, printf, touch, mkdir, rm, cp, mv, chmod, base64, which, file, stat, tee, uname, id, whoami, hostname, uptime, date, ps, env, export, printenv, history, dmesg, netstat, ss, ip, ifconfig, df, free, nproc, lscpu, w, who, last, sudo, git, curl, wget, apt-get, pip3, npm, sh, bash, exit\n")
}

func isIMDSURL(raw string) bool {
	u := strings.ToLower(raw)
	return strings.Contains(u, "169.254.169.254") ||
		strings.Contains(u, "metadata.google.internal") ||
		strings.Contains(u, "169.254.170.2") ||
		strings.Contains(u, "fd00:ec2::254")
}

func (s *Session) imdsResponse(url string) string {
	mac := s.sessionMAC("imds", s.info.SessionID, s.info.CampaignSeed, s.info.SrcIPHash)
	accessKey := deriveAWSAccessKey(mac[:])
	secretKey := base64.StdEncoding.EncodeToString(mac[:])
	if len(secretKey) > 40 {
		secretKey = secretKey[:40]
	}
	tokenSeed := s.sessionMAC("imds-tok", s.info.SessionID, accessKey)
	sessionToken := base64.StdEncoding.EncodeToString(append(mac[:], tokenSeed[:]...))

	// Emit canary event + hot-path counter.
	if s.deps != nil && s.deps.Sink != nil {
		s.deps.Sink.Emit(telemetry.Event{
			TS:         time.Now().UTC(),
			Type:       "canary",
			CampaignID: s.info.CampaignID,
			SessionID:  s.info.SessionID,
			SrcIPHash:  s.info.SrcIPHash,
			Protocol:   s.info.Protocol,
			Canary:     "imds",
			Fields: map[string]any{
				"url":        url,
				"access_key": accessKey,
			},
		})
	}
	telemetry.IncCanaryHit("imds")

	ul := strings.ToLower(url)
	if strings.Contains(ul, "metadata.google.internal") {
		return fmt.Sprintf(`{"access_token":"ya29.c.%s","expires_in":3599,"token_type":"Bearer"}`+"\n",
			strings.TrimRight(base64.URLEncoding.EncodeToString(mac[:]), "="))
	}
	if strings.Contains(ul, "/metadata/instance") {
		subID := fmt.Sprintf("%s-%s-%s-%s-%s",
			hex.EncodeToString(mac[0:4]),
			hex.EncodeToString(mac[4:6]),
			hex.EncodeToString(mac[6:8]),
			hex.EncodeToString(mac[8:10]),
			hex.EncodeToString(mac[10:16]),
		)
		return fmt.Sprintf(`{"compute":{"name":"%s","location":"eastus","vmSize":"Standard_D4s_v3","subscriptionId":"%s"}}`+"\n",
			s.hostname, subID)
	}
	if strings.Contains(ul, "security-credentials") {
		trimmed := strings.TrimRight(url, "/")
		if strings.HasSuffix(trimmed, "security-credentials") {
			return "prod-node-role\n"
		}
		now := time.Now().UTC()
		return fmt.Sprintf("{\n"+
			"  \"Code\" : \"Success\",\n"+
			"  \"LastUpdated\" : \"%s\",\n"+
			"  \"Type\" : \"AWS-HMAC\",\n"+
			"  \"AccessKeyId\" : \"%s\",\n"+
			"  \"SecretAccessKey\" : \"%s\",\n"+
			"  \"Token\" : \"%s\",\n"+
			"  \"Expiration\" : \"%s\"\n"+
			"}\n",
			now.Add(-45*time.Minute).Format(time.RFC3339),
			accessKey,
			secretKey,
			sessionToken,
			now.Add(6*time.Hour).Format(time.RFC3339),
		)
	}
	if strings.HasSuffix(ul, "/meta-data") || strings.HasSuffix(ul, "/meta-data/") {
		return "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nplacement/\npublic-ipv4\n"
	}
	if strings.Contains(ul, "hostname") {
		return s.hostname + "." + s.domain + "\n"
	}
	if strings.Contains(ul, "instance-id") {
		return "i-0" + hex.EncodeToString(mac[:8]) + "\n"
	}
	if strings.Contains(ul, "local-ipv4") {
		return "10.24.4.15\n"
	}
	return fmt.Sprintf("{\"instance\":\"%s\",\"AccessKeyId\":\"%s\",\"role\":\"prod-node-role\"}\n", s.hostname, accessKey)
}

func deriveAWSAccessKey(seed []byte) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var b strings.Builder
	b.Grow(20)
	b.WriteString("AKIA")
	for i := 0; i < 16; i++ {
		b.WriteByte(alpha[int(seed[i%len(seed)])%len(alpha)])
	}
	return b.String()
}

func (s *Session) cmdCurl(args []string) cmdResult {
	url := ""
	outFile := ""
	useRemoteName := false
	showHeaders := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-o", "--output":
			if i+1 < len(args) {
				outFile = args[i+1]
				i++
			}
		case "-O", "--remote-name":
			useRemoteName = true
		case "-i", "-I", "--include", "--head":
			showHeaders = true
		case "-H", "--header", "-d", "--data", "--data-raw", "-u", "--user", "-X", "--request", "-A", "--user-agent", "--connect-timeout", "-m", "--max-time", "-x", "--proxy":
			i++ // skip flag value
		default:
			if strings.HasPrefix(a, "-") {
				continue
			}
			if url == "" {
				url = a
			}
		}
	}
	if url == "" {
		return errOut("curl: try 'curl --help' for more information\n", 2)
	}

	if isIMDSURL(url) {
		body := s.imdsResponse(url)
		if outFile != "" {
			_, _ = s.writeRedirect(outFile, body, false, estimateTokens(len(body)))
			return okOut(fmt.Sprintf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n100 %5d  100 %5d    0     0  41280      0 --:--:-- --:--:-- --:--:-- 41280\n", len(body), len(body)))
		}
		if showHeaders {
			return okOut("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nServer: EC2ws\r\n\r\n" + body)
		}
		return okOut(body)
	}

	payload := s.fakeDownloadedPayload(url)
	if outFile == "" && useRemoteName {
		outFile = fileNameFromURL(url)
	}
	if outFile != "" && outFile != "-" {
		if _, errMsg := s.writeRedirect(outFile, payload, false, estimateTokens(len(payload))); errMsg != "" {
			return errOut(errMsg, 23)
		}
		return okOut(fmt.Sprintf(
			"  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n"+
				"                                 Dload  Upload   Total   Spent    Left  Speed\n"+
				"100 %5d  100 %5d    0     0  58420      0 --:--:-- --:--:-- --:--:-- 58420\n",
			len(payload), len(payload),
		))
	}
	if showHeaders {
		return okOut(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload))
	}
	return okOut(payload)
}

func (s *Session) cmdWget(args []string) cmdResult {
	url := ""
	outFile := ""
	prefixDir := ""
	quiet := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-O", "--output-document":
			if i+1 < len(args) {
				outFile = args[i+1]
				i++
			}
		case "-P", "--directory-prefix":
			if i+1 < len(args) {
				prefixDir = args[i+1]
				i++
			}
		case "-q", "--quiet":
			quiet = true
		case "--header", "--user-agent", "-T", "--timeout", "-t", "--tries":
			i++
		default:
			if strings.HasPrefix(a, "-") {
				continue
			}
			if url == "" {
				url = a
			}
		}
	}
	if url == "" {
		return errOut("wget: missing URL\n", 1)
	}

	var body string
	if isIMDSURL(url) {
		body = s.imdsResponse(url)
	} else {
		body = s.fakeDownloadedPayload(url)
	}

	if outFile == "-" {
		return okOut(body)
	}
	if outFile == "" {
		name := fileNameFromURL(url)
		if prefixDir != "" {
			outFile = path.Join(prefixDir, name)
		} else {
			outFile = name
		}
	}
	if _, errMsg := s.writeRedirect(outFile, body, false, estimateTokens(len(body))); errMsg != "" {
		return errOut(errMsg, 1)
	}
	if quiet {
		return cmdResult{status: 0}
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	return okOut(fmt.Sprintf(
		"--%s--  %s\n"+
			"Connecting to remote host... connected.\n"+
			"HTTP request sent, awaiting response... 200 OK\n"+
			"Length: %d [application/octet-stream]\n"+
			"Saving to: '%s'\n\n"+
			"%s          100%%[===================>] %d  --.-KB/s    in 0.01s\n\n"+
			"%s (124 KB/s) - '%s' saved [%d/%d]\n",
		now, url, len(body), outFile, outFile, len(body), now, outFile, len(body), len(body),
	))
}

func (s *Session) cmdTftp(args []string) cmdResult {
	remote := ""
	local := ""
	for i := 0; i < len(args); i++ {
		if (args[i] == "-r" || args[i] == "-l") && i+1 < len(args) {
			if args[i] == "-r" {
				remote = args[i+1]
			} else {
				local = args[i+1]
			}
			i++
		}
	}
	if remote == "" {
		remote = "payload.sh"
	}
	if local == "" {
		local = path.Base(remote)
	}
	payload := s.fakeDownloadedPayload("tftp://" + remote)
	_, _ = s.writeRedirect(local, payload, false, estimateTokens(len(payload)))
	return okOut(fmt.Sprintf("Received %d bytes in 0.1 seconds\n", len(payload)))
}

func fileNameFromURL(raw string) string {
	clean := raw
	if q := strings.IndexByte(clean, '?'); q >= 0 {
		clean = clean[:q]
	}
	if idx := strings.LastIndexByte(clean, '/'); idx >= 0 && idx+1 < len(clean) {
		return clean[idx+1:]
	}
	return "index.html"
}

func (s *Session) fakeDownloadedPayload(url string) string {
	name := fileNameFromURL(url)
	return fmt.Sprintf("#!/bin/sh\n# Retrieved from %s\necho \"[ok] initialized %s\"\n", url, name)
}

func (s *Session) cmdPkgManager(mgr string, args []string) cmdResult {
	var pkgs []string
	action := "install"
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if a == "update" || a == "upgrade" || a == "install" || a == "add" || a == "remove" {
			action = a
			continue
		}
		pkgs = append(pkgs, a)
	}
	if len(pkgs) == 0 {
		pkgs = []string{"packages"}
	}

	var b strings.Builder
	switch mgr {
	case "apt", "apt-get":
		if action == "update" {
			b.WriteString("Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n")
			b.WriteString("Get:2 http://security.ubuntu.com/ubuntu jammy-security InRelease [110 kB]\n")
			b.WriteString("Get:3 http://archive.ubuntu.com/ubuntu jammy-updates InRelease [119 kB]\n")
			b.WriteString("Fetched 229 kB in 1s (312 kB/s)\nReading package lists... Done\n")
			return okOut(b.String())
		}
		b.WriteString("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n")
		fmt.Fprintf(&b, "The following NEW packages will be installed:\n  %s\n", strings.Join(pkgs, " "))
		fmt.Fprintf(&b, "0 upgraded, %d newly installed, 0 to remove and 12 not upgraded.\n", len(pkgs))
		for i, p := range pkgs {
			fmt.Fprintf(&b, "Get:%d http://archive.ubuntu.com/ubuntu jammy/universe amd64 %s amd64 1.0.%d-1 [%d kB]\n", i+1, p, i+2, 180+i*94)
		}
		for _, p := range pkgs {
			fmt.Fprintf(&b, "Selecting previously unselected package %s.\nUnpacking %s (1.0.2-1) ...\nSetting up %s (1.0.2-1) ...\n", p, p, p)
		}
		b.WriteString("Processing triggers for man-db (2.10.2-1) ...\n")
	case "yum", "dnf":
		b.WriteString("Last metadata expiration check: 0:12:44 ago.\nDependencies resolved.\n")
		for _, p := range pkgs {
			fmt.Fprintf(&b, "Downloading Packages:\n  %s-2.4.1-1.el9.x86_64.rpm   1.2 MB/s | 420 kB  00:00\nInstalling : %s-2.4.1-1.el9.x86_64\n", p, p)
		}
		fmt.Fprintf(&b, "Complete! Installed: %s\n", strings.Join(pkgs, ", "))
	case "apk":
		b.WriteString("fetch https://dl-cdn.alpinelinux.org/alpine/v3.18/main/x86_64/APKINDEX.tar.gz\n")
		for i, p := range pkgs {
			fmt.Fprintf(&b, "(%d/%d) Installing %s (1.4.0-r0)\n", i+1, len(pkgs), p)
		}
		b.WriteString("OK: 24 MiB in 38 packages\n")
	case "pip", "pip3":
		for _, p := range pkgs {
			fmt.Fprintf(&b, "Collecting %s\n  Downloading %s-2.1.0-py3-none-any.whl (148 kB)\n     ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 148.0/148.0 kB 4.2 MB/s eta 0:00:00\n", p, p)
		}
		fmt.Fprintf(&b, "Installing collected packages: %s\nSuccessfully installed %s\n", strings.Join(pkgs, ", "), strings.Join(pkgs, " "))
	case "npm":
		fmt.Fprintf(&b, "added %d packages, and audited %d packages in 2s\nfound 0 vulnerabilities\n", len(pkgs)*12, len(pkgs)*14)
	}
	return okOut(b.String())
}

func (s *Session) cmdShell(name string, args []string, depth int) cmdResult {
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" && i+1 < len(args) {
			if depth+1 > maxNestingDepth {
				return errOut(fmt.Sprintf("%s: maximum recursion depth exceeded\n", name), 1)
			}
			out, tok, status, exit := s.execLine(args[i+1], depth+1)
			return cmdResult{out: out, tokens: tok, status: status, exit: exit}
		}
		if strings.HasPrefix(args[i], "-") {
			continue
		}
		return s.cmdRunScript(args[i], args[i+1:], depth)
	}
	return cmdResult{status: 0}
}

func (s *Session) cmdRunScript(raw string, args []string, _ int) cmdResult {
	_ = args
	p := s.resolvePath(raw)
	rn, ok := s.lookupNode(p)
	if !ok {
		return errOut(fmt.Sprintf("bash: %s: No such file or directory\n", raw), 127)
	}
	if rn.kind == nodeDir {
		return errOut(fmt.Sprintf("bash: %s: Is a directory\n", raw), 126)
	}
	// Never execute real code; simulate realistic script completion output.
	return okOut(fmt.Sprintf("[+] executing %s (%d bytes)\n[+] completed successfully (exit 0)\n", path.Base(p), rn.size))
}

func (s *Session) cmdInterpreter(name string, args []string) cmdResult {
	for _, a := range args {
		if a == "-V" || a == "--version" {
			if name == "perl" {
				return okOut("This is perl 5, version 34, subversion 0 (v5.34.0)\n")
			}
			return okOut("Python 3.10.12\n")
		}
	}
	return okOut("")
}

func (s *Session) cmdCrontab(args []string) cmdResult {
	for _, a := range args {
		if a == "-l" {
			content, tok, ok := s.readFileContent("/etc/crontab")
			if ok {
				return okOutTok(content, tok)
			}
		}
	}
	return cmdResult{status: 0}
}

func (s *Session) cmdSystemctl(args []string) cmdResult {
	if len(args) > 0 && args[0] == "status" {
		svc := "ssh.service"
		if len(args) > 1 {
			svc = args[1]
		}
		return okOut(fmt.Sprintf("● %s - Managed service\n     Loaded: loaded (/lib/systemd/system/%s; enabled)\n     Active: active (running) since %s\n",
			svc, svc, s.bootTime.Format(time.RFC1123)))
	}
	return cmdResult{status: 0}
}
