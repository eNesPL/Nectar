package threatintel

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

const redactedPlaceholder = "[REDACTED]"

// IOCAlert represents a threat intelligence alert eligible for external IOC export.
// Passwords are always masked by every export formatter per DESIGN.md section 10.3.
type IOCAlert struct {
	Timestamp     time.Time `json:"timestamp"`
	CampaignID    string    `json:"campaign_id,omitempty"`
	SrcIP         string    `json:"src_ip,omitempty"`
	SrcIPHash     string    `json:"src_ip_hash,omitempty"`
	Provider      string    `json:"provider,omitempty"`
	Protocol      string    `json:"protocol,omitempty"`
	ActorClass    string    `json:"actor_class,omitempty"`
	Severity      string    `json:"severity,omitempty"`
	Summary       string    `json:"summary,omitempty"`
	Intents       []string  `json:"intents,omitempty"`
	MITRETags     []string  `json:"mitre_tags,omitempty"`
	URLs          []string  `json:"urls,omitempty"`
	Packages      []string  `json:"packages,omitempty"`
	SSHKeys       []string  `json:"ssh_keys,omitempty"`
	SHA256Uploads []string  `json:"sha256_uploads,omitempty"`
	Password      string    `json:"password,omitempty"`
}

func sanitizeAlert(a IOCAlert) IOCAlert {
	out := a
	if out.Password != "" {
		if out.Summary != "" {
			out.Summary = strings.ReplaceAll(out.Summary, out.Password, redactedPlaceholder)
		}
		out.Password = redactedPlaceholder
	}
	if out.Provider == "" && out.SrcIP != "" {
		if prov, _ := AttributeIPString(out.SrcIP); prov != "" {
			out.Provider = prov
		}
	}
	return out
}

// FormatJSON serializes alerts as JSON with passwords always masked.
func FormatJSON(alerts []IOCAlert) ([]byte, error) {
	sanitized := make([]IOCAlert, 0, len(alerts))
	for _, a := range alerts {
		sanitized = append(sanitized, sanitizeAlert(a))
	}
	return json.MarshalIndent(sanitized, "", "  ")
}

// STIXBundle represents a STIX 2.1 bundle.
type STIXBundle struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Objects []any  `json:"objects"`
}

type stixExternalRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
}

type stixIndicator struct {
	Type               string            `json:"type"`
	SpecVersion        string            `json:"spec_version"`
	ID                 string            `json:"id"`
	Created            string            `json:"created"`
	Modified           string            `json:"modified"`
	Name               string            `json:"name"`
	Description        string            `json:"description,omitempty"`
	IndicatorTypes     []string          `json:"indicator_types"`
	Pattern            string            `json:"pattern"`
	PatternType        string            `json:"pattern_type"`
	ValidFrom          string            `json:"valid_from"`
	Labels             []string          `json:"labels,omitempty"`
	ExternalReferences []stixExternalRef `json:"external_references,omitempty"`
}

type stixObservedData struct {
	Type           string                 `json:"type"`
	SpecVersion    string                 `json:"spec_version"`
	ID             string                 `json:"id"`
	Created        string                 `json:"created"`
	Modified       string                 `json:"modified"`
	FirstObserved  string                 `json:"first_observed"`
	LastObserved   string                 `json:"last_observed"`
	NumberObserved int                    `json:"number_observed"`
	Objects        map[string]interface{} `json:"objects"`
}

// FormatSTIX21 serializes alerts as a STIX 2.1 Bundle containing indicator and observed-data objects.
func FormatSTIX21(alerts []IOCAlert) ([]byte, error) {
	objects := make([]any, 0, len(alerts)*2)

	var bundleSeed strings.Builder
	bundleSeed.WriteString("nectar-stix-bundle:")

	for i, raw := range alerts {
		a := sanitizeAlert(raw)
		ts := a.Timestamp.UTC()
		if ts.IsZero() {
			ts = time.Unix(0, 0).UTC()
		}
		tsStr := ts.Format("2006-01-02T15:04:05.000Z")

		seedKey := fmt.Sprintf("%d|%s|%s|%s|%s", i, tsStr, a.CampaignID, a.SrcIP, a.Protocol)
		bundleSeed.WriteString(seedKey)

		pattern, obsObjects := buildSTIXPatternAndObservables(a)
		if pattern == "" {
			continue
		}

		labels := buildSTIXLabels(a)
		extRefs := make([]stixExternalRef, 0, len(a.MITRETags))
		for _, tag := range a.MITRETags {
			t := strings.TrimSpace(tag)
			if t == "" {
				continue
			}
			extRefs = append(extRefs, stixExternalRef{
				SourceName: "mitre-attack",
				ExternalID: t,
			})
		}

		name := "Nectar Honeypot IOC"
		if a.Protocol != "" && a.SrcIP != "" {
			name = fmt.Sprintf("Nectar %s activity from %s", strings.ToUpper(a.Protocol), a.SrcIP)
		} else if a.SrcIP != "" {
			name = fmt.Sprintf("Nectar activity from %s", a.SrcIP)
		}

		ind := stixIndicator{
			Type:               "indicator",
			SpecVersion:        "2.1",
			ID:                 "indicator--" + deterministicUUID("indicator:"+seedKey),
			Created:            tsStr,
			Modified:           tsStr,
			Name:               name,
			Description:        a.Summary,
			IndicatorTypes:     []string{"malicious-activity"},
			Pattern:            pattern,
			PatternType:        "stix",
			ValidFrom:          tsStr,
			Labels:             labels,
			ExternalReferences: extRefs,
		}

		obs := stixObservedData{
			Type:           "observed-data",
			SpecVersion:    "2.1",
			ID:             "observed-data--" + deterministicUUID("observed:"+seedKey),
			Created:        tsStr,
			Modified:       tsStr,
			FirstObserved:  tsStr,
			LastObserved:   tsStr,
			NumberObserved: 1,
			Objects:        obsObjects,
		}

		objects = append(objects, ind, obs)
	}

	bundle := STIXBundle{
		Type:    "bundle",
		ID:      "bundle--" + deterministicUUID(bundleSeed.String()),
		Objects: objects,
	}
	return json.MarshalIndent(bundle, "", "  ")
}

func buildSTIXPatternAndObservables(a IOCAlert) (string, map[string]interface{}) {
	var clauses []string
	obs := make(map[string]interface{})
	nextIdx := 0

	if ipStr := strings.TrimSpace(a.SrcIP); ipStr != "" {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				clauses = append(clauses, fmt.Sprintf("ipv4-addr:value = '%s'", escapeSTIX(addr.String())))
				obs[strconv.Itoa(nextIdx)] = map[string]any{
					"type":  "ipv4-addr",
					"value": addr.String(),
				}
				nextIdx++
			} else {
				clauses = append(clauses, fmt.Sprintf("ipv6-addr:value = '%s'", escapeSTIX(addr.String())))
				obs[strconv.Itoa(nextIdx)] = map[string]any{
					"type":  "ipv6-addr",
					"value": addr.String(),
				}
				nextIdx++
			}
		}
	}

	for _, u := range a.URLs {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		clauses = append(clauses, fmt.Sprintf("url:value = '%s'", escapeSTIX(u)))
		obs[strconv.Itoa(nextIdx)] = map[string]any{
			"type":  "url",
			"value": u,
		}
		nextIdx++
	}

	for _, h := range a.SHA256Uploads {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		clauses = append(clauses, fmt.Sprintf("file:hashes.'SHA-256' = '%s'", escapeSTIX(h)))
		obs[strconv.Itoa(nextIdx)] = map[string]any{
			"type": "file",
			"hashes": map[string]string{
				"SHA-256": h,
			},
		}
		nextIdx++
	}

	if len(clauses) == 0 {
		return "", nil
	}
	return "[" + strings.Join(clauses, " OR ") + "]", obs
}

func buildSTIXLabels(a IOCAlert) []string {
	seen := make(map[string]struct{})
	var labels []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		labels = append(labels, s)
	}
	add(a.Protocol)
	add(a.ActorClass)
	add(a.Provider)
	add(a.Severity)
	for _, intent := range a.Intents {
		add(intent)
	}
	return labels
}

func escapeSTIX(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// CrowdSecDecision represents a CrowdSec bouncer/LAPI decision entry.
type CrowdSecDecision struct {
	Value    string `json:"value"`
	Type     string `json:"type"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
	Origin   string `json:"origin,omitempty"`
}

// FormatCrowdSec serializes alerts as CrowdSec bouncer decision JSON.
func FormatCrowdSec(alerts []IOCAlert) ([]byte, error) {
	decisions := make([]CrowdSecDecision, 0, len(alerts))
	seenIP := make(map[string]struct{})

	for _, raw := range alerts {
		a := sanitizeAlert(raw)
		ipStr := strings.TrimSpace(a.SrcIP)
		if ipStr == "" {
			continue
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		normalizedIP := addr.Unmap().String()
		if _, dup := seenIP[normalizedIP]; dup {
			continue
		}
		seenIP[normalizedIP] = struct{}{}

		decisions = append(decisions, CrowdSecDecision{
			Value:    normalizedIP,
			Type:     "ip",
			Duration: crowdSecDuration(a.Severity),
			Scenario: crowdSecScenario(a),
			Origin:   "nectar",
		})
	}
	return json.MarshalIndent(decisions, "", "  ")
}

func crowdSecDuration(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "72h"
	case "high":
		return "24h"
	case "medium":
		return "12h"
	default:
		return "4h"
	}
}

func crowdSecScenario(a IOCAlert) string {
	proto := strings.ToLower(strings.TrimSpace(a.Protocol))
	if proto == "" {
		proto = "generic"
	}
	if len(a.Intents) > 0 && strings.TrimSpace(a.Intents[0]) != "" {
		return fmt.Sprintf("nectar/%s-%s", proto, strings.ToLower(strings.TrimSpace(a.Intents[0])))
	}
	return fmt.Sprintf("nectar/%s-honeypot", proto)
}

// AbuseIPDBReport represents an AbuseIPDB v2 report payload.
type AbuseIPDBReport struct {
	IP         string `json:"ip"`
	Categories []int  `json:"categories"`
	Comment    string `json:"comment"`
	ReportedAt string `json:"reportedAt,omitempty"`
}

// FormatAbuseIPDB serializes alerts as AbuseIPDB-compatible JSON report entries.
func FormatAbuseIPDB(alerts []IOCAlert) ([]byte, error) {
	reports := make([]AbuseIPDBReport, 0, len(alerts))
	seenIP := make(map[string]struct{})

	for _, raw := range alerts {
		a := sanitizeAlert(raw)
		ipStr := strings.TrimSpace(a.SrcIP)
		if ipStr == "" {
			continue
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		normalizedIP := addr.Unmap().String()
		if _, dup := seenIP[normalizedIP]; dup {
			continue
		}
		seenIP[normalizedIP] = struct{}{}

		comment := buildAbuseComment(a)
		var reportedAt string
		if !a.Timestamp.IsZero() {
			reportedAt = a.Timestamp.UTC().Format(time.RFC3339)
		}

		reports = append(reports, AbuseIPDBReport{
			IP:         normalizedIP,
			Categories: mapAbuseIPDBCategories(a),
			Comment:    comment,
			ReportedAt: reportedAt,
		})
	}
	return json.MarshalIndent(reports, "", "  ")
}

func buildAbuseComment(a IOCAlert) string {
	if strings.TrimSpace(a.Summary) != "" {
		return strings.TrimSpace(a.Summary)
	}
	var parts []string
	if a.Protocol != "" {
		parts = append(parts, "protocol="+a.Protocol)
	}
	if a.ActorClass != "" {
		parts = append(parts, "actor="+a.ActorClass)
	}
	if len(a.Intents) > 0 {
		parts = append(parts, "intents="+strings.Join(a.Intents, ","))
	}
	if len(a.MITRETags) > 0 {
		parts = append(parts, "mitre="+strings.Join(a.MITRETags, ","))
	}
	if len(parts) == 0 {
		return "Nectar honeypot malicious activity detected"
	}
	return "Nectar honeypot: " + strings.Join(parts, "; ")
}

func mapAbuseIPDBCategories(a IOCAlert) []int {
	cats := make(map[int]struct{})
	add := func(id int) { cats[id] = struct{}{} }

	switch strings.ToLower(strings.TrimSpace(a.Protocol)) {
	case "ssh", "telnet":
		add(22) // SSH
		add(18) // Brute-Force
	case "http", "https", "mcp", "ollama", "openai":
		add(21) // Web App Attack
	case "postgres", "mysql", "mongodb", "redis", "elasticsearch", "mssql":
		add(15) // Hacking
		add(18) // Brute-Force
	}

	if strings.Contains(strings.ToLower(a.ActorClass), "crawler") || strings.Contains(strings.ToLower(a.ActorClass), "bot") {
		add(19) // Bad Web Bot
	}

	for _, intent := range a.Intents {
		switch strings.ToLower(strings.TrimSpace(intent)) {
		case "download_attempt", "persistence_attempt", "crypto_miner_attempt", "db_rce", "db_ransom":
			add(15) // Hacking
			add(20) // Exploited Host
		case "install_attempt", "evasion", "db_exfil":
			add(15) // Hacking
		case "recon", "cred_hunt":
			add(14) // Port Scan
		}
	}

	if len(cats) == 0 {
		add(15) // Hacking (default)
	}

	out := make([]int, 0, len(cats))
	for id := range cats {
		out = append(out, id)
	}
	sort.Ints(out)
	return out
}
