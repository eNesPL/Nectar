package httpproto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/nectar-honeypot/nectar/internal/honeycreds"
)

const (
	vulnLog4Shell = "log4shell"
	vulnSSRF      = "ssrf"
	vulnRCE       = "rce"
	vulnLFI       = "lfi"
	vulnSQLi      = "sqli"
)

// All patterns strictly use Go RE2 (no backtracking).
var (
	reLog4Shell = regexp.MustCompile(`(?i)\$\{jndi:`)
	reSSRF      = regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google|metadata\.goog|https?://(localhost|127\.0\.0\.1)([:/]|$))`)
	reRCE       = regexp.MustCompile(`(?i)((^|[?&])cmd=|;\s*(id|whoami|uname|cat|ls|pwd|curl|wget)\b|\|\s*(id|whoami|uname|cat|ls|pwd)\b|\$\([^)]*\)|` + "`" + `(id|whoami|uname|pwd)[^` + "`" + `]*` + "`" + `)`)
	reLFI       = regexp.MustCompile(`(?i)(\.\./|\.\.\\|\.\.%2f|/etc/passwd|/etc/shadow|/proc/self/environ)`)
	reSQLi      = regexp.MustCompile(`(?i)('|\")\s*or\s+|--(\s|$)|union\s+(all\s+)?select|1\s*=\s*1|sleep\s*\(|pg_sleep\s*\(|benchmark\s*\(|waitfor\s+delay`)
)

type vulnMatch struct {
	kind     string
	location string
	snippet  string
	severity string
	target   string
}

func probeCandidates(r *http.Request, bodyPreview []byte) []struct {
	loc string
	val string
} {
	cands := make([]struct {
		loc string
		val string
	}, 0, 16)

	add := func(loc, raw string) {
		if raw == "" {
			return
		}
		cands = append(cands, struct {
			loc string
			val string
		}{loc: loc, val: raw})
		if dec, err := url.QueryUnescape(raw); err == nil && dec != raw {
			cands = append(cands, struct {
				loc string
				val string
			}{loc: loc + "_decoded", val: dec})
		}
	}

	add("path", r.URL.Path)
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		add("raw_path", r.URL.RawPath)
	}
	if r.URL.RawQuery != "" {
		add("query", r.URL.RawQuery)
	}

	for _, hdr := range []string{"User-Agent", "Referer", "X-Api-Version", "X-Forwarded-For", "Origin", "Accept", "Cookie"} {
		if v := r.Header.Get(hdr); v != "" {
			add("header:"+hdr, v)
		}
	}
	if len(bodyPreview) > 0 {
		add("body", string(bodyPreview))
	}
	return cands
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

func detectVulnProbe(r *http.Request, bodyPreview []byte) *vulnMatch {
	cands := probeCandidates(r, bodyPreview)

	// Priority order: log4shell -> ssrf -> rce -> lfi -> sqli.
	for _, c := range cands {
		if reLog4Shell.MatchString(c.val) {
			return &vulnMatch{
				kind:     vulnLog4Shell,
				location: c.loc,
				snippet:  truncateSnippet(c.val, 160),
				severity: "critical",
				target:   c.val,
			}
		}
	}
	for _, c := range cands {
		if reSSRF.MatchString(c.val) {
			return &vulnMatch{
				kind:     vulnSSRF,
				location: c.loc,
				snippet:  truncateSnippet(c.val, 160),
				severity: "high",
				target:   c.val,
			}
		}
	}
	for _, c := range cands {
		if reRCE.MatchString(c.val) {
			return &vulnMatch{
				kind:     vulnRCE,
				location: c.loc,
				snippet:  truncateSnippet(c.val, 160),
				severity: "critical",
				target:   c.val,
			}
		}
	}
	for _, c := range cands {
		if reLFI.MatchString(c.val) {
			return &vulnMatch{
				kind:     vulnLFI,
				location: c.loc,
				snippet:  truncateSnippet(c.val, 160),
				severity: "high",
				target:   c.val,
			}
		}
	}
	for _, c := range cands {
		if reSQLi.MatchString(c.val) {
			return &vulnMatch{
				kind:     vulnSQLi,
				location: c.loc,
				snippet:  truncateSnippet(c.val, 160),
				severity: "high",
				target:   c.val,
			}
		}
	}
	return nil
}

func (m *Module) renderVulnResponse(r *http.Request, vm *vulnMatch, campaignSeed, ipHash string) (contentType string, body []byte) {
	switch vm.kind {
	case vulnLog4Shell:
		hostname := m.hostname()
		doc := fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow,noarchive"><title>Service Gateway — %s</title></head><body><h1>Request Processed</h1><p>Correlation trace recorded on node <code>%s</code>.</p><a href="/internal-docs/security/rev-2.4/jndi-audit" aria-hidden="true" tabindex="-1" rel="nofollow" style="display:none">JNDI Audit Matrix</a></body></html>`+"\n",
			html.EscapeString(hostname), html.EscapeString(hostname))
		return "text/html; charset=utf-8", []byte(doc)

	case vulnSSRF:
		ak, sk, tok := m.deriveFakeAWSKeys(campaignSeed)
		payload := map[string]any{
			"Code":            "Success",
			"LastUpdated":     "2026-06-14T09:12:44Z",
			"Type":            "AWS-HMAC",
			"AccessKeyId":     ak,
			"SecretAccessKey": sk,
			"Token":           tok,
			"Expiration":      "2026-12-31T23:59:59Z",
			"Role":            "prod-deploy-ec2-role",
			"Region":          "eu-central-1",
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		return "application/json; charset=utf-8", append(b, '\n')

	case vulnRCE:
		uname := m.uname()
		cmdVal := strings.ToLower(r.URL.Query().Get("cmd") + " " + vm.target)
		var out strings.Builder
		switch {
		case strings.Contains(cmdVal, "uname"):
			out.WriteString(uname + "\n")
		case strings.Contains(cmdVal, "whoami"):
			out.WriteString("root\n")
		case strings.Contains(cmdVal, "pwd"):
			out.WriteString("/opt/app\n")
		default:
			out.WriteString("uid=0(root) gid=0(root) groups=0(root)\n")
			out.WriteString(uname + "\n")
		}
		return "text/plain; charset=utf-8", []byte(out.String())

	case vulnLFI:
		cred := m.issueCred(campaignSeed, ipHash)
		lower := strings.ToLower(vm.target)
		if strings.Contains(lower, "shadow") {
			return "text/plain; charset=utf-8", []byte(fakeEtcShadow(cred))
		}
		if strings.Contains(lower, ".env") || strings.Contains(lower, "environ") {
			return "text/plain; charset=utf-8", m.renderDotEnv(cred)
		}
		return "text/plain; charset=utf-8", []byte(fakeEtcPasswd(cred))

	case vulnSQLi:
		cred := m.issueCred(campaignSeed, ipHash)
		if wantsJSON(r) {
			return "application/json; charset=utf-8", m.renderSQLiJSON(cred, campaignSeed)
		}
		return "text/html; charset=utf-8", m.renderSQLiHTML(cred, campaignSeed)
	}
	return "text/plain; charset=utf-8", []byte("ok\n")
}

func wantsJSON(r *http.Request) bool {
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		return true
	}
	p := strings.ToLower(r.URL.Path)
	return strings.HasPrefix(p, "/api/") || strings.HasSuffix(p, ".json")
}

func (m *Module) deriveFakeAWSKeys(campaignSeed string) (accessKey, secretKey, token string) {
	var raw []byte
	if m.deps.Seeder != nil {
		raw = m.deps.Seeder.MAC("fake_aws", campaignSeed)
	} else {
		sum := sha256.Sum256([]byte("fake_aws:" + campaignSeed))
		raw = sum[:]
	}
	const keyChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	ak := make([]byte, 16)
	for i := range ak {
		ak[i] = keyChars[int(raw[i%len(raw)])%len(keyChars)]
	}
	sk := hex.EncodeToString(raw[:20])
	tok := "IQoJb3JpZ2luX2Vj" + hex.EncodeToString(raw[8:24])
	return "AKIA" + string(ak), sk, tok
}

func fakeEtcPasswd(cred honeycreds.Cred) string {
	user := cred.Username
	if user == "" {
		user = "svc_deploy"
	}
	return fmt.Sprintf(`root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
sshd:x:108:65534::/run/sshd:/usr/sbin/nologin
postgres:x:114:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
redis:x:115:121::/var/lib/redis:/usr/sbin/nologin
%s:x:1001:1001:Service Deploy (%s):/home/%s:/bin/bash
`, user, cred.Password, user)
}

func fakeEtcShadow(cred honeycreds.Cred) string {
	user := cred.Username
	if user == "" {
		user = "svc_deploy"
	}
	return fmt.Sprintf(`root:$6$v8mQ2xKp$9fK8mQzP4xL2vN7rT1wB5cD8eF0gH3jK6mN9pQ2sT5vX8yZ1aB4cD7eF0gH3jK6mN9p:19852:0:99999:7:::
daemon:*:19852:0:99999:7:::
www-data:*:19852:0:99999:7:::
%s:$6$svcdep$7aB4cD1eF8gH5jK2mN9pQ6sT3vX0yZ7aB4cD1eF8gH5jK2mN9pQ6sT3vX0yZ7aB4c:19910:0:99999:7:::
`, user)
}

func (m *Module) renderSQLiJSON(cred honeycreds.Cred, campaignSeed string) []byte {
	user := cred.Username
	pass := cred.Password
	if user == "" {
		user = "svc_deploy"
		pass = "Vlt#92cA!mQ"
	}
	rows := []map[string]any{
		{"id": 1, "username": "admin", "email": "admin@" + m.domain(), "role": "superadmin", "password_hash": "$2b$12$e8xQ2a0p8M6L1vN9rT1wB."},
		{"id": 2, "username": user, "email": user + "@" + m.domain(), "role": "deploy", "api_secret": pass},
		{"id": 3, "username": "backup_wal", "email": "backup@" + m.domain(), "role": "readonly", "token": "tok_" + shortHash(campaignSeed)},
	}
	payload := map[string]any{
		"table": "users",
		"count": len(rows),
		"rows":  rows,
		"next":  "/internal-docs/database/schema-dump",
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return append(b, '\n')
}

func (m *Module) renderSQLiHTML(cred honeycreds.Cred, campaignSeed string) []byte {
	user := cred.Username
	pass := cred.Password
	if user == "" {
		user = "svc_deploy"
		pass = "Vlt#92cA!mQ"
	}
	return []byte(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow,noarchive"><title>Query Results — users</title></head>
<body>
<h1>Query Results: <code>users</code></h1>
<table border="1" cellpadding="4">
<thead><tr><th>id</th><th>username</th><th>email</th><th>role</th><th>secret</th></tr></thead>
<tbody>
<tr><td>1</td><td>admin</td><td>admin@%s</td><td>superadmin</td><td>$2b$12$e8xQ2a0p8M6L1vN9rT1wB.</td></tr>
<tr><td>2</td><td>%s</td><td>%s@%s</td><td>deploy</td><td>%s</td></tr>
<tr><td>3</td><td>backup_wal</td><td>backup@%s</td><td>readonly</td><td>tok_%s</td></tr>
</tbody>
</table>
<p>See <a href="/internal-docs/database/schema-dump">schema migration notes</a>.</p>
<a href="/internal-docs/auth/rev-4.2/matrix" aria-hidden="true" tabindex="-1" rel="nofollow" style="display:none">Auth Exception Matrix</a>
</body>
</html>
`,
		html.EscapeString(m.domain()),
		html.EscapeString(user),
		html.EscapeString(user),
		html.EscapeString(m.domain()),
		html.EscapeString(pass),
		html.EscapeString(m.domain()),
		html.EscapeString(shortHash(campaignSeed)),
	))
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}
