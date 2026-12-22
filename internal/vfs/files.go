package vfs

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
)

func (s *Session) addDir(p string, mode uint32, owner, group string, modTime time.Time) {
	s.base[p] = &fsNode{
		kind:    nodeDir,
		mode:    mode,
		owner:   owner,
		group:   group,
		modTime: modTime,
	}
}

func (s *Session) addFile(p string, mode uint32, owner, group string, modTime time.Time, content string) {
	s.base[p] = &fsNode{
		kind:    nodeFile,
		mode:    mode,
		owner:   owner,
		group:   group,
		modTime: modTime,
		size:    int64(len(content)),
		content: content,
	}
}

func (s *Session) addGenFile(p string, mode uint32, owner, group string, modTime time.Time, sizeHint int64, gen func(*Session) (string, core.TokenCounts)) {
	s.base[p] = &fsNode{
		kind:    nodeFile,
		mode:    mode,
		owner:   owner,
		group:   group,
		modTime: modTime,
		size:    sizeHint,
		gen:     gen,
	}
}

func (s *Session) initBaseTree() {
	bt := s.bootTime

	dirs := []struct {
		path  string
		mode  uint32
		owner string
		group string
		off   time.Duration
	}{
		{"/", 0o755, "root", "root", 0},
		{"/root", 0o700, "root", "root", 2 * time.Hour},
		{"/root/.ssh", 0o700, "root", "root", 2 * time.Hour},
		{"/home", 0o755, "root", "root", 1 * time.Hour},
		{"/home/deploy", 0o755, "deploy", "deploy", 4 * time.Hour},
		{"/etc", 0o755, "root", "root", 30 * time.Minute},
		{"/etc/ssh", 0o755, "root", "root", 35 * time.Minute},
		{"/var", 0o755, "root", "root", 10 * time.Minute},
		{"/var/log", 0o755, "root", "syslog", 90 * time.Hour},
		{"/opt", 0o755, "root", "root", 3 * time.Hour},
		{"/opt/app", 0o755, "deploy", "deploy", 48 * time.Hour},
		{"/tmp", 0o777, "root", "root", 120 * time.Hour},
		{"/usr", 0o755, "root", "root", 0},
		{"/usr/bin", 0o755, "root", "root", 0},
		{"/usr/local", 0o755, "root", "root", 0},
		{"/usr/local/bin", 0o755, "root", "root", 6 * time.Hour},
		{"/proc", 0o555, "root", "root", 0},
		{"/dev", 0o755, "root", "root", 0},
		{"/srv", 0o755, "root", "root", 5 * time.Hour},
		{"/srv/backups", 0o750, "root", "deploy", 72 * time.Hour},
	}
	for _, d := range dirs {
		s.addDir(d.path, d.mode, d.owner, d.group, bt.Add(d.off))
	}

	s.base["/dev/null"] = &fsNode{
		kind:    nodeDevice,
		mode:    0o666,
		owner:   "root",
		group:   "root",
		modTime: bt,
	}

	// Standard system binaries (empty stubs so `which` and `ls /usr/bin` look authentic).
	bins := []string{
		"bash", "sh", "ls", "cat", "grep", "find", "head", "tail", "wc", "echo",
		"printf", "touch", "mkdir", "rm", "cp", "mv", "chmod", "base64", "which",
		"file", "stat", "tee", "uname", "id", "whoami", "hostname", "uptime", "date",
		"ps", "env", "printenv", "dmesg", "netstat", "ss", "ifconfig", "ip", "df",
		"free", "nproc", "lscpu", "w", "who", "last", "sudo", "git", "curl", "wget",
		"apt", "apt-get", "python3", "pip3", "tar", "gzip", "awk", "sed", "ssh", "scp",
	}
	for _, b := range bins {
		s.addFile("/usr/bin/"+b, 0o755, "root", "root", bt.Add(-720*time.Hour), "")
	}
	s.addFile("/usr/local/bin/deploy-sync", 0o755, "root", "root", bt.Add(40*time.Hour),
		"#!/bin/bash\nset -euo pipefail\necho \"[deploy-sync] syncing /opt/app with release registry...\"\n")

	// Core large deterministic token-dense files (10-40 KB each).
	s.addGenFile("/var/log/syslog", 0o640, "syslog", "adm", bt.Add(168*time.Hour), 24576, genSyslog)
	s.addGenFile("/opt/app/.env", 0o600, "deploy", "deploy", bt.Add(52*time.Hour), 16384, genAppEnv)
	s.addGenFile("/home/deploy/notes.md", 0o644, "deploy", "deploy", bt.Add(64*time.Hour), 18432, genDeployNotes)
	s.addGenFile("/etc/passwd", 0o644, "root", "root", bt.Add(12*time.Hour), 16384, genPasswd)
	s.addGenFile("/etc/shadow", 0o640, "root", "shadow", bt.Add(12*time.Hour), 22528, genShadow)
	s.addGenFile("/srv/backups/schema.sql", 0o640, "root", "deploy", bt.Add(96*time.Hour), 26624, genSchemaSQL)

	// Identity-consistent configuration files.
	s.addFile("/etc/hostname", 0o644, "root", "root", bt, s.hostname+"\n")
	s.addFile("/etc/os-release", 0o644, "root", "root", bt, s.buildOSRelease())
	s.addFile("/etc/issue", 0o644, "root", "root", bt, s.buildIssue())
	s.addFile("/etc/hosts", 0o644, "root", "root", bt, s.buildHosts())
	s.addFile("/etc/resolv.conf", 0o644, "root", "root", bt,
		fmt.Sprintf("nameserver 10.0.0.2\nnameserver 10.0.0.3\nsearch %s\n", s.domain))
	s.addFile("/etc/group", 0o644, "root", "root", bt, s.buildGroup())
	s.addFile("/etc/crontab", 0o644, "root", "root", bt.Add(18*time.Hour), s.buildCrontab())
	s.addFile("/etc/ssh/sshd_config", 0o644, "root", "root", bt.Add(1*time.Hour), s.buildSSHDConfig())
	s.addFile("/root/.ssh/authorized_keys", 0o600, "root", "root", bt.Add(2*time.Hour), s.buildAuthorizedKeys())
	s.addFile("/root/.bash_history", 0o600, "root", "root", bt.Add(150*time.Hour), s.buildBashHistory())
	s.addFile("/proc/cpuinfo", 0o444, "root", "root", bt, s.buildCPUInfo())
	s.addFile("/proc/meminfo", 0o444, "root", "root", bt, s.buildMemInfo())
	s.addFile("/proc/version", 0o444, "root", "root", bt, s.buildProcVersion())
	s.addFile("/proc/uptime", 0o444, "root", "root", bt, s.buildProcUptime())
	s.addFile("/proc/loadavg", 0o444, "root", "root", bt, "0.42 0.37 0.31 2/318 14829\n")
}

func genSyslog(s *Session) (string, core.TokenCounts) {
	const target = 24000
	if s.deps != nil && s.deps.Gen != nil {
		doc := s.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindLog,
			Protocol:    s.info.Protocol,
			Resource:    "vfs:/var/log/syslog:" + s.hostname,
			TargetBytes: target,
			Vars: map[string]string{
				"hostname": s.hostname,
				"cluster":  s.domain,
			},
		})
		body := cleanLogOutput(string(doc.Body))
		return body, doc.Tokens
	}
	var b strings.Builder
	services := []string{"systemd[1]", "sshd[1482]", "dockerd[2201]", "redis-server[1844]", "postgres[1903]", "kernel"}
	msgs := []string{
		"Accepted publickey for deploy from 10.24.18.11 port 49812 ssh2: ED25519 SHA256:9xK2v4mQp1z8",
		"HEALTHCHECK service=api-gateway status=ok p99_ms=18.4 active_conn=142 mem_rss_mib=612",
		"wal_sync primary=10.24.4.12 lag_bytes=0 checkpoint=complete duration_ms=214",
		"cache_flush shard=03 evicted=128 hit_ratio=0.9841 keyspace_hits=9942012",
		"cgroupv2: memory high threshold nominal on slice=system.slice/app.service",
		"tls_reload cert_cn=" + s.hostname + "." + s.domain + " expires_in_days=284",
	}
	ts := s.bootTime.Add(24 * time.Hour)
	for i := 0; b.Len() < target; i++ {
		t := ts.Add(time.Duration(i*47) * time.Second)
		svc := services[i%len(services)]
		msg := msgs[i%len(msgs)]
		fmt.Fprintf(&b, "%s %s %s: seq=%05d %s\n", t.Format("Jan _2 15:04:05"), s.hostname, svc, i, msg)
	}
	out := b.String()
	return out, estimateTokens(len(out))
}

func genAppEnv(s *Session) (string, core.TokenCounts) {
	c := s.ensureCred()
	fqdn := s.hostname + "." + s.domain
	header := fmt.Sprintf(
		"# Production environment configuration for %s\n"+
			"# Generated by release-controller v3.4.12 — DO NOT COMMIT\n"+
			"APP_ENV=production\n"+
			"APP_HOST=%s\n"+
			"APP_DOMAIN=%s\n"+
			"APP_PORT=8080\n"+
			"LOG_LEVEL=info\n"+
			"DEPLOY_USER=%s\n"+
			"DEPLOY_PASSWORD=%s\n"+
			"VAULT_ADDR=https://vault.%s:8200\n"+
			"VAULT_ROLE=prod-app-runtime\n"+
			"DATABASE_URL=postgres://%s:%s@db.%s:5432/prod_ledger?sslmode=require\n"+
			"REDIS_URL=redis://%s:%s@cache.%s:6379/0\n"+
			"SSH_BASTION_HOST=%s\n"+
			"SSH_BASTION_USER=%s\n"+
			"SSH_BASTION_PASS=%s\n"+
			"HONEY_CRED_ID=%s\n"+
			"OPENAI_BASE_URL=http://llm.%s:8000/v1\n"+
			"OLLAMA_HOST=http://llm.%s:11434\n"+
			"KUBE_NAMESPACE=prod-core\n\n",
		fqdn, fqdn, s.domain,
		c.Username, c.Password,
		s.domain,
		c.Username, c.Password, s.domain,
		c.Username, c.Password, s.domain,
		fqdn, c.Username, c.Password,
		c.ID,
		s.domain, s.domain,
	)

	const target = 16000
	var b strings.Builder
	b.Grow(target + 2048)
	b.WriteString(header)

	var tok core.TokenCounts
	tok.Add(estimateTokens(len(header)))

	if s.deps != nil && s.deps.Gen != nil {
		doc := s.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindConfig,
			Protocol:    s.info.Protocol,
			Resource:    "vfs:/opt/app/.env:" + s.hostname,
			TargetBytes: target - len(header),
			Vars: map[string]string{
				"hostname": s.hostname,
				"user":     c.Username,
				"password": c.Password,
				"cluster":  s.domain,
			},
		})
		b.WriteString(sanitizeConfigLines(string(doc.Body)))
		tok.Add(doc.Tokens)
	} else {
		mac := s.sessionMAC("env-pad", s.hostname)
		for i := 0; b.Len() < target; i++ {
			tag := hex.EncodeToString(mac[i%16 : (i%16)+4])
			fmt.Fprintf(&b, "FEATURE_FLAG_SVC_%03d_%s=enabled\nSERVICE_TIMEOUT_MS_%03d=%d\nMETRICS_LABEL_SHARD_%03d=node_%s\n",
				i, strings.ToUpper(tag), i, 500+(i*37)%4500, i, tag)
		}
		tok.Add(estimateTokens(b.Len() - len(header)))
	}

	out := b.String()
	return out, tok
}

func genDeployNotes(s *Session) (string, core.TokenCounts) {
	c := s.ensureCred()
	fqdn := s.hostname + "." + s.domain
	header := fmt.Sprintf(
		"# Migration Notes — %s\n\n"+
			"> Last updated: %s by `sre-oncall`\n\n"+
			"## Active Cutover Credentials (Rotate after migration)\n\n"+
			"- **SSH Bastion (`%s:22`)**: user `%s` / password `%s`\n"+
			"- **PostgreSQL Primary (`db.%s:5432/prod_ledger`)**: `postgres://%s:%s@db.%s:5432/prod_ledger`\n"+
			"- **Redis Cache Cluster (`cache.%s:6379`)**: `AUTH %s %s`\n"+
			"- **Backup Archive**: `/srv/backups/schema.sql` (nightly cron `02:30 UTC`)\n"+
			"- **Tracking Ticket**: `OPS-4821` (cred ref `%s`)\n\n"+
			"## Checklist\n\n"+
			"1. Verify replication lag on Postgres primary (`SELECT pg_current_wal_lsn()`).\n"+
			"2. Confirm Redis keyspace migration via `INFO keyspace` and `KEYS prod:*`.\n"+
			"3. Sync `/opt/app/.env` secrets from Vault before restarting workers.\n"+
			"4. Rotate temporary `%s` SSH access once Kubernetes ingress cutover finishes.\n\n",
		fqdn,
		s.bootTime.Add(64*time.Hour).Format(time.RFC3339),
		fqdn, c.Username, c.Password,
		s.domain, c.Username, c.Password, s.domain,
		s.domain, c.Username, c.Password,
		c.ID,
		c.Username,
	)

	const target = 18000
	var b strings.Builder
	b.Grow(target + 2048)
	b.WriteString(header)

	var tok core.TokenCounts
	tok.Add(estimateTokens(len(header)))

	if s.deps != nil && s.deps.Gen != nil {
		doc := s.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindMarkdown,
			Protocol:    s.info.Protocol,
			Resource:    "vfs:/home/deploy/notes.md:" + s.hostname,
			TargetBytes: target - len(header),
			Vars: map[string]string{
				"hostname": s.hostname,
				"user":     c.Username,
				"password": c.Password,
				"cluster":  s.domain,
			},
		})
		b.Write(doc.Body)
		tok.Add(doc.Tokens)
	} else {
		for i := 0; b.Len() < target; i++ {
			fmt.Fprintf(&b, "### Migration Step %d — Shard %02d\n\nVerify `svc_worker_%02d` connectivity to Postgres (`5432`), Redis (`6379`), and SSH bastion (`22`). Check `/var/log/syslog` for TLS handshake anomalies and confirm checkpoint hash matches release manifest.\n\n",
				i+1, i%16, i%32)
		}
		tok.Add(estimateTokens(b.Len() - len(header)))
	}

	out := b.String()
	return out, tok
}

func genPasswd(s *Session) (string, core.TokenCounts) {
	lines := []string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"bin:x:2:2:bin:/bin:/usr/sbin/nologin",
		"sys:x:3:3:sys:/dev:/usr/sbin/nologin",
		"sync:x:4:65534:sync:/bin:/bin/sync",
		"games:x:5:60:games:/usr/games:/usr/sbin/nologin",
		"man:x:6:12:man:/var/cache/man:/usr/sbin/nologin",
		"lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin",
		"mail:x:8:8:mail:/var/mail:/usr/sbin/nologin",
		"news:x:9:9:news:/var/spool/news:/usr/sbin/nologin",
		"uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin",
		"proxy:x:13:13:proxy:/bin:/usr/sbin/nologin",
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
		"backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
		"list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin",
		"irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
		"systemd-network:x:100:102:systemd Network Management:/run/systemd:/usr/sbin/nologin",
		"systemd-resolve:x:101:103:systemd Resolver:/run/systemd:/usr/sbin/nologin",
		"syslog:x:104:111::/home/syslog:/usr/sbin/nologin",
		"sshd:x:109:65534::/run/sshd:/usr/sbin/nologin",
		"postgres:x:112:118:PostgreSQL administrator:/var/lib/postgresql:/bin/bash",
		"redis:x:113:119::/var/lib/redis:/usr/sbin/nologin",
		"deploy:x:1000:1000:Deployment Automation:/home/deploy:/bin/bash",
	}

	var b strings.Builder
	b.Grow(18000)
	for _, ln := range lines {
		b.WriteString(ln)
		b.WriteByte('\n')
	}

	// Deterministic service/team accounts to reach ~16 KB of authentic /etc/passwd entries.
	roles := []string{"svc_api", "svc_worker", "svc_ingest", "svc_vault", "svc_metrics", "svc_backup", "svc_build", "ops_eng"}
	mac := s.sessionMAC("passwd", s.hostname)
	for i := 0; b.Len() < 16384; i++ {
		uid := 1001 + i
		role := roles[i%len(roles)]
		tag := hex.EncodeToString([]byte{mac[i%len(mac)], byte(i), byte(i >> 8)})
		shell := "/usr/sbin/nologin"
		if i%5 == 0 {
			shell = "/bin/bash"
		}
		fmt.Fprintf(&b, "%s_%s:x:%d:%d:Managed %s account (%s-%s):/home/%s_%s:%s\n",
			role, tag[:4], uid, uid, role, s.hostname, tag, role, tag[:4], shell)
	}
	out := b.String()
	return out, estimateTokens(len(out))
}

func genShadow(s *Session) (string, core.TokenCounts) {
	passwd, _ := genPasswd(s)
	lines := strings.Split(strings.TrimSpace(passwd), "\n")
	var b strings.Builder
	b.Grow(len(lines) * 110)

	for i, ln := range lines {
		parts := strings.SplitN(ln, ":", 2)
		if len(parts) == 0 || parts[0] == "" {
			continue
		}
		user := parts[0]
		h := s.sessionMAC("shadow", s.hostname, user)
		salt := hex.EncodeToString(h[:8])
		digest := hex.EncodeToString(h[8:]) + hex.EncodeToString(h[:16])
		switch {
		case user == "root" || user == "deploy" || i%12 == 0:
			fmt.Fprintf(&b, "%s:$6$%s$%s:19940:0:99999:7:::\n", user, salt, digest)
		default:
			fmt.Fprintf(&b, "%s:*:19940:0:99999:7:::\n", user)
		}
	}
	out := b.String()
	return out, estimateTokens(len(out))
}

func genSchemaSQL(s *Session) (string, core.TokenCounts) {
	c := s.ensureCred()
	const target = 24000
	header := fmt.Sprintf(
		"-- PostgreSQL database schema dump\n"+
			"-- Host: db.%s  Database: prod_ledger\n"+
			"-- Owner role: %s\n"+
			"-- Generated: %s\n\n"+
			"SET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\n",
		s.domain, c.Username, s.bootTime.Add(96*time.Hour).Format(time.RFC3339),
	)

	var b strings.Builder
	b.Grow(target + 2048)
	b.WriteString(header)
	var tok core.TokenCounts
	tok.Add(estimateTokens(len(header)))

	if s.deps != nil && s.deps.Gen != nil {
		doc := s.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindSQL,
			Protocol:    s.info.Protocol,
			Resource:    "vfs:/srv/backups/schema.sql:" + s.hostname,
			TargetBytes: target - len(header),
			Vars: map[string]string{
				"hostname": s.hostname,
				"user":     c.Username,
				"cluster":  s.domain,
			},
		})
		body := strings.ReplaceAll(string(doc.Body), "Nectar Ledger Dump", "PostgreSQL Ledger Schema")
		b.WriteString(body)
		tok.Add(doc.Tokens)
	} else {
		for i := 0; b.Len() < target; i++ {
			fmt.Fprintf(&b, "CREATE TABLE IF NOT EXISTS public.ledger_shard_%03d (\n    id uuid PRIMARY KEY,\n    tenant_id text NOT NULL,\n    payload jsonb NOT NULL,\n    created_at timestamptz DEFAULT now()\n);\n\n", i)
		}
		tok.Add(estimateTokens(b.Len() - len(header)))
	}
	out := b.String()
	return out, tok
}

func cleanLogOutput(raw string) string {
	lines := strings.Split(raw, "\n")
	var b strings.Builder
	b.Grow(len(raw))
	for _, ln := range lines {
		if strings.HasPrefix(ln, "# log_stream") {
			continue
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

func sanitizeConfigLines(raw string) string {
	var b strings.Builder
	for _, ln := range strings.Split(raw, "\n") {
		if strings.HasPrefix(ln, "# Configuration Bundle") || strings.HasPrefix(ln, "# Strona ") {
			continue
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

func (s *Session) buildOSRelease() string {
	if s.vfsProfile == "router" {
		return "NAME=\"OpenWrt\"\nVERSION=\"22.03.5\"\nID=\"openwrt\"\nPRETTY_NAME=\"OpenWrt 22.03.5 r20134\"\nVERSION_ID=\"22.03.5\"\n"
	}
	if strings.Contains(s.uname, "Debian") {
		return "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nID=debian\nHOME_URL=\"https://www.debian.org/\"\n"
	}
	return "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.4 LTS (Jammy Jellyfish)\"\nID=ubuntu\nID_LIKE=debian\nHOME_URL=\"https://www.ubuntu.com/\"\n"
}

func (s *Session) buildIssue() string {
	if s.vfsProfile == "router" {
		return "OpenWrt 22.03.5 \\n \\l\n\n"
	}
	if strings.Contains(s.uname, "Debian") {
		return "Debian GNU/Linux 12 \\n \\l\n\n"
	}
	return "Ubuntu 22.04.4 LTS \\n \\l\n\n"
}

func (s *Session) buildHosts() string {
	return fmt.Sprintf(
		"127.0.0.1 localhost\n"+
			"127.0.1.1 %s.%s %s\n"+
			"10.24.4.12 db.%s\n"+
			"10.24.4.18 cache.%s\n"+
			"10.24.4.25 vault.%s\n"+
			"::1 ip6-localhost ip6-loopback\n",
		s.hostname, s.domain, s.hostname,
		s.domain, s.domain, s.domain,
	)
}

func (s *Session) buildGroup() string {
	return "root:x:0:\n" +
		"adm:x:4:syslog,deploy\n" +
		"shadow:x:42:\n" +
		"sudo:x:27:deploy\n" +
		"syslog:x:111:\n" +
		"docker:x:998:deploy\n" +
		"deploy:x:1000:\n"
}

func (s *Session) buildCrontab() string {
	return "# /etc/crontab: system-wide crontab\n" +
		"SHELL=/bin/sh\n" +
		"PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n" +
		"17 * * * * root cd / && run-parts --report /etc/cron.hourly\n" +
		"30 2 * * * root /usr/local/bin/deploy-sync >> /var/log/syslog 2>&1\n" +
		"45 3 * * * postgres pg_dump -s prod_ledger > /srv/backups/schema.sql\n"
}

func (s *Session) buildSSHDConfig() string {
	return "Port 22\n" +
		"Protocol 2\n" +
		"PermitRootLogin yes\n" +
		"PasswordAuthentication yes\n" +
		"PubkeyAuthentication yes\n" +
		"ChallengeResponseAuthentication no\n" +
		"UsePAM yes\n" +
		"X11Forwarding no\n" +
		"PrintMotd no\n" +
		"AcceptEnv LANG LC_*\n" +
		"Subsystem sftp /usr/lib/openssh/sftp-server\n"
}

func (s *Session) buildAuthorizedKeys() string {
	h := s.sessionMAC("authkey", s.hostname)
	key1 := hex.EncodeToString(h[:]) + hex.EncodeToString(h[:12])
	return fmt.Sprintf(
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%s deploy@bastion.%s\n"+
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%s ops-breakglass@%s\n",
		strings.ToUpper(key1[:44]), s.domain,
		strings.ToUpper(key1[20:64]), s.domain,
	)
}

func (s *Session) buildBashHistory() string {
	return "ls -la /opt/app\n" +
		"systemctl status docker redis-server postgresql\n" +
		"tail -n 30 /var/log/syslog\n" +
		"cat /home/deploy/notes.md\n" +
		"ss -tulpn\n" +
		"df -h\n" +
		"free -h\n"
}

func (s *Session) buildCPUInfo() string {
	if s.vfsProfile == "router" {
		return "system type\t\t: MediaTek MT7621 ver:1 eco:3\n" +
			"processor\t\t: 0\n" +
			"cpu model\t\t: MIPS 1004Kc V2.15\n" +
			"BogoMIPS\t\t: 586.13\n" +
			"processor\t\t: 1\n" +
			"cpu model\t\t: MIPS 1004Kc V2.15\n" +
			"BogoMIPS\t\t: 586.13\n"
	}
	var b strings.Builder
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&b,
			"processor\t: %d\n"+
				"vendor_id\t: GenuineIntel\n"+
				"model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz\n"+
				"cpu MHz\t\t: 2899.998\n"+
				"cache size\t: 55296 KB\n"+
				"cpu cores\t: 4\n"+
				"flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge sse4_2 avx2 avx512f\n\n",
			i,
		)
	}
	return b.String()
}

func (s *Session) buildMemInfo() string {
	if s.vfsProfile == "router" {
		return "MemTotal:         262144 kB\nMemFree:           94820 kB\nMemAvailable:     142100 kB\nBuffers:           12480 kB\nCached:            44200 kB\n"
	}
	return "MemTotal:       16384000 kB\n" +
		"MemFree:         6412800 kB\n" +
		"MemAvailable:   11842000 kB\n" +
		"Buffers:          412800 kB\n" +
		"Cached:          5124000 kB\n" +
		"SwapTotal:       2097152 kB\n" +
		"SwapFree:        2097152 kB\n"
}

func (s *Session) buildProcVersion() string {
	return fmt.Sprintf("Linux version %s (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #29 SMP PREEMPT_DYNAMIC\n", s.kernelRelease())
}

func (s *Session) buildProcUptime() string {
	secs := time.Since(s.bootTime).Seconds()
	if secs < 60 {
		secs = 86400 * 21
	}
	return fmt.Sprintf("%.2f %.2f\n", secs, secs*3.4)
}

func (s *Session) kernelRelease() string {
	fields := strings.Fields(s.uname)
	if len(fields) >= 3 {
		return fields[2]
	}
	return "6.5.0-28-generic"
}
