package redis

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/identity"
)

const redisVersion = "7.2.4"

var keyCategories = []struct {
	prefix  string
	keyType string
	count   int
	parts   []string
}{
	{"session:prod:", "hash", 56, []string{"usr", "admin", "svc", "web", "api", "portal", "console"}},
	{"oauth:token:", "hash", 48, []string{"access", "refresh", "jwt", "oidc", "pkce", "bearer"}},
	{"billing:cache:", "string", 48, []string{"invoice", "ledger", "quota", "plan", "stripe", "usage"}},
	{"vault:sync:", "hash", 42, []string{"lease", "pki", "transit", "kv", "approle", "prod"}},
	{"k8s:secret:", "hash", 40, []string{"ingress", "db", "registry", "tls", "sa", "webhook"}},
	{"llm:prompt:", "string", 46, []string{"sys", "rag", "embed", "trace", "eval", "agent"}},
}

// buildKeyspace produces a deterministic sorted list of ~280 realistic enterprise Redis keys.
func buildKeyspace(seeder *core.Seeder) ([]string, map[string]string) {
	rng := seededRand(seeder, "redis", "keyspace")
	keys := make([]string, 0, 280)
	types := make(map[string]string, 280)
	seen := make(map[string]struct{}, 280)

	for _, cat := range keyCategories {
		for i := 0; i < cat.count; i++ {
			part := cat.parts[rng.IntN(len(cat.parts))]
			id := fmt.Sprintf("%04x%04x", rng.Uint32()&0xffff, (i*2654435761)&0xffff)
			key := fmt.Sprintf("%s%s:%s", cat.prefix, part, id)
			if _, ok := seen[key]; ok {
				key = fmt.Sprintf("%s%s:%s:%d", cat.prefix, part, id, i)
			}
			seen[key] = struct{}{}
			keys = append(keys, key)
			types[key] = cat.keyType
		}
	}
	sort.Strings(keys)
	return keys, types
}

func defaultConfigMap(port int) map[string]string {
	if port <= 0 {
		port = defaultPort
	}
	return map[string]string{
		"dir":                         "/var/lib/redis",
		"dbfilename":                  "dump.rdb",
		"appendonly":                  "yes",
		"appendfilename":              "appendonly.aof",
		"bind":                        "0.0.0.0 -::1",
		"port":                        strconv.Itoa(port),
		"protected-mode":              "no",
		"requirepass":                 "Vlt#prod-cache-92a",
		"maxmemory":                   "8589934592",
		"maxmemory-policy":            "allkeys-lru",
		"save":                        "3600 1 300 100 60 10000",
		"loglevel":                    "notice",
		"logfile":                     "/var/log/redis/redis-server.log",
		"daemonize":                   "no",
		"databases":                   "16",
		"timeout":                     "0",
		"tcp-keepalive":               "300",
		"replica-read-only":           "yes",
		"hz":                          "10",
		"io-threads":                  "4",
		"active-rehashing":            "yes",
		"stop-writes-on-bgsave-error": "yes",
	}
}

func isSensitiveKey(key string) bool {
	lk := strings.ToLower(key)
	return strings.Contains(lk, "secret") ||
		strings.Contains(lk, "vault") ||
		strings.Contains(lk, "auth") ||
		strings.Contains(lk, "cred") ||
		strings.Contains(lk, "token") ||
		strings.Contains(lk, "pass")
}

func resolveKeyType(key string, known map[string]string) string {
	if t, ok := known[key]; ok {
		return t
	}
	lk := strings.ToLower(key)
	if strings.HasPrefix(lk, "session:") ||
		strings.HasPrefix(lk, "oauth:") ||
		strings.HasPrefix(lk, "vault:") ||
		strings.HasPrefix(lk, "k8s:secret:") ||
		strings.Contains(lk, "hash") ||
		strings.Contains(lk, "user:") {
		return "hash"
	}
	return "string"
}

func buildHashFields(seeder *core.Seeder, key string, credUser, credPass string) []string {
	rng := seededRand(seeder, "redis-hash", key)
	var b [8]byte
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	tok := hex.EncodeToString(b[:])
	ts := fmt.Sprintf("2026-%02d-%02dT%02d:%02d:%02dZ",
		1+rng.IntN(12), 1+rng.IntN(28), rng.IntN(24), rng.IntN(60), rng.IntN(60))

	fields := []string{
		"key_id", key,
		"env", "prod",
		"cluster", "prod-eu-central-1",
		"revision", fmt.Sprintf("r%d.%d", 1+rng.IntN(5), rng.IntN(20)),
		"updated_at", ts,
		"ttl_seconds", strconv.Itoa(300 + rng.IntN(86400)),
		"owner_team", "platform-core",
		"access_token", "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + tok + "." + hex.EncodeToString(b[:4]),
		"checksum_sha256", tok + tok + tok + tok,
		"vault_path", "secret/data/prod/" + strings.ReplaceAll(key, ":", "/"),
	}
	if credUser != "" || credPass != "" {
		fields = append(fields,
			"service_user", credUser,
			"service_password", credPass,
		)
	}
	return fields
}

func buildInfo(seeder *core.Seeder, ident *identity.Identity, port int, keyCount int, connected int64, section string) string {
	rng := seededRand(seeder, "redis", "info")
	var runBuf [20]byte
	for i := range runBuf {
		runBuf[i] = byte(rng.Uint32())
	}
	runID := hex.EncodeToString(runBuf[:])

	osLine := "Linux 6.5.0-28-generic x86_64"
	uptimeSec := int64(86400 * (30 + rng.IntN(120)))
	if ident != nil {
		if parts := strings.Fields(ident.Uname); len(parts) >= 3 {
			osLine = fmt.Sprintf("%s %s x86_64", parts[0], parts[2])
		}
		if !ident.BootTime.IsZero() {
			if d := time.Since(ident.BootTime); d > 0 {
				uptimeSec = int64(d.Seconds())
			}
		}
	}
	if port <= 0 {
		port = defaultPort
	}
	if connected < 1 {
		connected = 1
	}
	expires := keyCount * 6 / 10
	usedMem := int64(48*1024*1024) + int64(rng.IntN(64*1024*1024))
	usedMemMB := float64(usedMem) / (1024 * 1024)
	peakMemMB := usedMemMB * 1.18

	sections := map[string]string{
		"server": fmt.Sprintf(
			"# Server\r\nredis_version:%s\r\nredis_git_sha1:00000000\r\nredis_git_dirty:0\r\nredis_build_id:a4f9c2d10e8b3312\r\nredis_mode:standalone\r\nos:%s\r\narch_bits:64\r\nmonotonic_clock:POSIX clock_gettime\r\nmultiplexing_api:epoll\r\natomicvar_api:c11-builtin\r\ngcc_version:11.4.0\r\nprocess_id:1412\r\nrun_id:%s\r\ntcp_port:%d\r\nserver_time_usec:%d\r\nuptime_in_seconds:%d\r\nuptime_in_days:%d\r\nhz:10\r\nconfigured_hz:10\r\nlru_clock:%d\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\n",
			redisVersion, osLine, runID, port, time.Now().UnixMicro(), uptimeSec, uptimeSec/86400, rng.IntN(16777215),
		),
		"clients": fmt.Sprintf(
			"# Clients\r\nconnected_clients:%d\r\ncluster_connections:0\r\nmaxclients:10000\r\nclient_recent_max_input_buffer:20480\r\nclient_recent_max_output_buffer:0\r\nblocked_clients:0\r\ntracking_clients:0\r\nclients_in_timeout_table:0\r\n",
			connected+3,
		),
		"memory": fmt.Sprintf(
			"# Memory\r\nused_memory:%d\r\nused_memory_human:%.2fM\r\nused_memory_rss:%d\r\nused_memory_rss_human:%.2fM\r\nused_memory_peak:%d\r\nused_memory_peak_human:%.2fM\r\nused_memory_overhead:2412544\r\nused_memory_startup:865120\r\nused_memory_dataset:%d\r\ntotal_system_memory:16777216000\r\ntotal_system_memory_human:15.62G\r\nmaxmemory:8589934592\r\nmaxmemory_human:8.00G\r\nmaxmemory_policy:allkeys-lru\r\nmem_fragmentation_ratio:1.08\r\nmem_allocator:jemalloc-5.3.0\r\n",
			usedMem, usedMemMB, usedMem*108/100, usedMemMB*1.08, int64(float64(usedMem)*1.18), peakMemMB, usedMem-2412544,
		),
		"persistence": "# Persistence\r\nloading:0\r\nasync_loading:0\r\ncurrent_cow_peak:0\r\ncurrent_cow_size:0\r\nrdb_changes_since_last_save:14\r\nrdb_bgsave_in_progress:0\r\nrdb_last_save_time:1766320400\r\nrdb_last_bgsave_status:ok\r\nrdb_last_bgsave_time_sec:1\r\nrdb_current_bgsave_time_sec:-1\r\naof_enabled:1\r\naof_rewrite_in_progress:0\r\naof_last_bgrewrite_status:ok\r\naof_last_write_status:ok\r\n",
		"stats": fmt.Sprintf(
			"# Stats\r\ntotal_connections_received:%d\r\ntotal_commands_processed:%d\r\ninstantaneous_ops_per_sec:%d\r\ntotal_net_input_bytes:%d\r\ntotal_net_output_bytes:%d\r\nrejected_connections:0\r\nexpired_keys:%d\r\nevicted_keys:0\r\nkeyspace_hits:%d\r\nkeyspace_misses:%d\r\npubsub_channels:4\r\npubsub_patterns:1\r\n",
			12000+rng.IntN(5000), 480000+rng.IntN(90000), 18+rng.IntN(90),
			14200000+rng.IntN(2000000), 98400000+rng.IntN(10000000),
			4200+rng.IntN(800), 312000+rng.IntN(50000), 18400+rng.IntN(2000),
		),
		"replication": "# Replication\r\nrole:master\r\nconnected_slaves:0\r\nmaster_failover_state:no-failover\r\nmaster_replid:" + runID + "\r\nmaster_replid2:0000000000000000000000000000000000000000\r\nmaster_repl_offset:1492831\r\nsecond_repl_offset:-1\r\nrepl_backlog_active:1\r\nrepl_backlog_size:1048576\r\n",
		"cpu":         "# CPU\r\nused_cpu_sys:412.184210\r\nused_cpu_user:829.441022\r\nused_cpu_sys_children:12.041921\r\nused_cpu_user_children:48.882014\r\n",
		"modules":     "# Modules\r\n",
		"errorstats":  "# Errorstats\r\n",
		"cluster":     "# Cluster\r\ncluster_enabled:0\r\n",
		"keyspace": fmt.Sprintf(
			"# Keyspace\r\ndb0:keys=%d,expires=%d,avg_ttl=41289000\r\n",
			keyCount, expires,
		),
	}

	sec := strings.ToLower(strings.TrimSpace(section))
	if sec == "" || sec == "default" || sec == "all" || sec == "everything" {
		order := []string{"server", "clients", "memory", "persistence", "stats", "replication", "cpu", "modules", "errorstats", "cluster", "keyspace"}
		var sb strings.Builder
		for i, name := range order {
			if i > 0 {
				sb.WriteString("\r\n")
			}
			sb.WriteString(sections[name])
		}
		return sb.String()
	}
	if s, ok := sections[sec]; ok {
		return s
	}
	return ""
}

func seededRand(seeder *core.Seeder, protocol, resource string) *rand.Rand {
	if seeder != nil {
		return seeder.Rand(protocol, resource)
	}
	sum := sha256.Sum256([]byte(protocol + ":" + resource))
	return rand.New(rand.NewChaCha8(sum))
}

func fallbackJSON(key, credUser, credPass string, targetBytes int) core.Doc {
	var sb strings.Builder
	sb.WriteString(`{"key":`)
	sb.WriteString(strconv.Quote(key))
	sb.WriteString(`,"env":"prod","cluster":"prod-eu-central-1"`)
	if credUser != "" || credPass != "" {
		sb.WriteString(`,"service_user":`)
		sb.WriteString(strconv.Quote(credUser))
		sb.WriteString(`,"service_password":`)
		sb.WriteString(strconv.Quote(credPass))
	}
	sb.WriteString(`,"records":[`)
	idx := 0
	for sb.Len() < targetBytes-64 {
		if idx > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":"rec_%04x","status":"active","region":"eu-central-1","latency_ms":%d}`, idx, 12+(idx*7)%85)
		idx++
	}
	sb.WriteString(`]}`)
	body := []byte(sb.String())
	o := int64((len(body) + 2) / 3)
	return core.Doc{
		Body: body,
		Tokens: core.TokenCounts{
			O200k:  o,
			Claude: int64(float64(o) * 1.1),
			SP:     int64(float64(o) * 1.15),
		},
		Template: "redis_fallback_json",
	}
}
