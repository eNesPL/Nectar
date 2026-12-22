package threatintel

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAttributeIP_AICrawlersAndClouds(t *testing.T) {
	cases := []struct {
		ip       string
		provider string
		category string
	}{
		// AI crawlers (note: OpenAI & Perplexity overlap broader Azure/AWS CIDRs;
		// AI crawler must win via precedence / longest-prefix match).
		{"20.171.206.42", "openai", CategoryAICrawler},
		{"160.79.104.15", "anthropic", CategoryAICrawler},
		{"2607:6bc0::42", "anthropic", CategoryAICrawler},
		{"119.8.130.5", "deepseek", CategoryAICrawler},
		{"18.97.1.229", "perplexity", CategoryAICrawler},
		{"44.208.221.197", "perplexity", CategoryAICrawler},
		{"47.128.12.34", "bytespider", CategoryAICrawler},
		{"110.249.201.9", "bytespider", CategoryAICrawler},

		// Cloud providers
		{"3.10.20.30", "aws", CategoryCloud},
		{"54.160.1.2", "aws", CategoryCloud},
		{"34.80.1.5", "gcp", CategoryCloud},
		{"35.192.10.20", "gcp", CategoryCloud},
		{"20.10.20.30", "azure", CategoryCloud},
		{"13.64.5.6", "azure", CategoryCloud},
		{"159.89.10.20", "digitalocean", CategoryCloud},
		{"167.99.55.66", "digitalocean", CategoryCloud},
		{"2604:a880:400:d0::1", "digitalocean", CategoryCloud},

		// Unknown / RFC1918 / documentation IPs
		{"192.0.2.1", "", ""},
		{"10.0.0.1", "", ""},
		{"127.0.0.1", "", ""},
		{"", "", ""},
		{"not-an-ip", "", ""},
	}

	for _, tc := range cases {
		prov, cat := AttributeIPString(tc.ip)
		if prov != tc.provider || cat != tc.category {
			t.Errorf("AttributeIPString(%q) = (%q, %q), want (%q, %q)",
				tc.ip, prov, cat, tc.provider, tc.category)
		}

		if parsed := net.ParseIP(tc.ip); parsed != nil {
			p2, c2 := AttributeIP(parsed)
			if p2 != tc.provider || c2 != tc.category {
				t.Errorf("AttributeIP(%s) = (%q, %q), want (%q, %q)",
					tc.ip, p2, c2, tc.provider, tc.category)
			}
		}
	}

	if prov, cat := AttributeIP(nil); prov != "" || cat != "" {
		t.Errorf("AttributeIP(nil) = (%q, %q), want empty", prov, cat)
	}
}

func sampleAlertsWithSecret(secret string) []IOCAlert {
	return []IOCAlert{
		{
			Timestamp:     time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
			CampaignID:    "camp-001",
			SrcIP:         "159.89.10.20",
			SrcIPHash:     "hash-abc",
			Protocol:      "ssh",
			ActorClass:    "autonomous_ai_agent",
			Severity:      "high",
			Summary:       "SSH login as root (password: " + secret + ") attempted download and persistence",
			Intents:       []string{"download_attempt", "persistence_attempt"},
			MITRETags:     []string{"T1105", "T1098.004"},
			URLs:          []string{"http://198.51.100.4/drop.sh"},
			Packages:      []string{"nmap", "curl"},
			SSHKeys:       []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey attacker@host"},
			SHA256Uploads: []string{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
			Password:      secret,
		},
	}
}

func TestFormatJSON_MasksPassword(t *testing.T) {
	const secret = "SuperSecretPass!999"
	alerts := sampleAlertsWithSecret(secret)

	raw, err := FormatJSON(alerts)
	if err != nil {
		t.Fatalf("FormatJSON error: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, secret) {
		t.Fatalf("FormatJSON leaked password in output:\n%s", text)
	}

	var decoded []IOCAlert
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal FormatJSON output: %v", err)
	}
	if len(decoded) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(decoded))
	}
	if decoded[0].Password != "[REDACTED]" {
		t.Errorf("expected masked password [REDACTED], got %q", decoded[0].Password)
	}
	if decoded[0].Provider != "digitalocean" {
		t.Errorf("expected auto-attributed provider digitalocean, got %q", decoded[0].Provider)
	}
}

func TestFormatSTIX21_ValidBundleAndMasksPassword(t *testing.T) {
	const secret = "Hunter2_StixSecret!"
	alerts := sampleAlertsWithSecret(secret)

	raw, err := FormatSTIX21(alerts)
	if err != nil {
		t.Fatalf("FormatSTIX21 error: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, secret) {
		t.Fatalf("FormatSTIX21 leaked password in output:\n%s", text)
	}

	var bundle struct {
		Type    string           `json:"type"`
		ID      string           `json:"id"`
		Objects []map[string]any `json:"objects"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("unmarshal STIX bundle: %v", err)
	}
	if bundle.Type != "bundle" || !strings.HasPrefix(bundle.ID, "bundle--") {
		t.Fatalf("invalid STIX bundle header: type=%q id=%q", bundle.Type, bundle.ID)
	}
	if len(bundle.Objects) != 2 {
		t.Fatalf("expected 2 STIX objects (indicator + observed-data), got %d", len(bundle.Objects))
	}

	var hasIndicator, hasObserved bool
	for _, obj := range bundle.Objects {
		switch obj["type"] {
		case "indicator":
			hasIndicator = true
			if obj["spec_version"] != "2.1" {
				t.Errorf("indicator spec_version = %v, want 2.1", obj["spec_version"])
			}
			pattern, _ := obj["pattern"].(string)
			if !strings.Contains(pattern, "ipv4-addr:value = '159.89.10.20'") {
				t.Errorf("indicator pattern missing ipv4-addr: %q", pattern)
			}
			if !strings.Contains(pattern, "url:value = 'http://198.51.100.4/drop.sh'") {
				t.Errorf("indicator pattern missing url: %q", pattern)
			}
		case "observed-data":
			hasObserved = true
			if obj["spec_version"] != "2.1" {
				t.Errorf("observed-data spec_version = %v, want 2.1", obj["spec_version"])
			}
			if _, ok := obj["objects"].(map[string]any); !ok {
				t.Errorf("observed-data missing objects map")
			}
		}
	}
	if !hasIndicator || !hasObserved {
		t.Fatalf("expected both indicator and observed-data, got indicator=%v observed=%v", hasIndicator, hasObserved)
	}
}

func TestFormatCrowdSec_DecisionsAndMasksPassword(t *testing.T) {
	const secret = "CrowdSec_Pass_12345"
	alerts := sampleAlertsWithSecret(secret)

	raw, err := FormatCrowdSec(alerts)
	if err != nil {
		t.Fatalf("FormatCrowdSec error: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("FormatCrowdSec leaked password:\n%s", string(raw))
	}

	var decisions []CrowdSecDecision
	if err := json.Unmarshal(raw, &decisions); err != nil {
		t.Fatalf("unmarshal CrowdSec output: %v", err)
	}
	if len(decisions) != 1 {
		t.Fatalf("expected 1 decision, got %d", len(decisions))
	}
	d := decisions[0]
	if d.Value != "159.89.10.20" || d.Type != "ip" || d.Duration != "24h" {
		t.Errorf("unexpected CrowdSec decision: %+v", d)
	}
	if d.Scenario != "nectar/ssh-download_attempt" {
		t.Errorf("unexpected scenario: %q", d.Scenario)
	}
}

func TestFormatAbuseIPDB_CategoriesAndMasksPassword(t *testing.T) {
	const secret = "AbuseIPDB_Secret_987"
	alerts := sampleAlertsWithSecret(secret)

	raw, err := FormatAbuseIPDB(alerts)
	if err != nil {
		t.Fatalf("FormatAbuseIPDB error: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("FormatAbuseIPDB leaked password:\n%s", string(raw))
	}

	var reports []AbuseIPDBReport
	if err := json.Unmarshal(raw, &reports); err != nil {
		t.Fatalf("unmarshal AbuseIPDB output: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("expected 1 report, got %d", len(reports))
	}
	r := reports[0]
	if r.IP != "159.89.10.20" {
		t.Errorf("unexpected IP: %q", r.IP)
	}
	if !strings.Contains(r.Comment, "[REDACTED]") {
		t.Errorf("expected redacted marker in comment, got %q", r.Comment)
	}
	wantCats := map[int]bool{15: true, 18: true, 20: true, 22: true}
	for _, c := range r.Categories {
		delete(wantCats, c)
	}
	if len(wantCats) != 0 {
		t.Errorf("missing expected AbuseIPDB categories %v in %v", wantCats, r.Categories)
	}
}
