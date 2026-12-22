package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"24h", 24 * time.Hour, false},
		{"7d", 7 * 24 * time.Hour, false},
		{"30d", 30 * 24 * time.Hour, false},
		{"1d12h", 36 * time.Hour, false},
		{"15m", 15 * time.Minute, false},
		{"", 0, true},
		{"0s", 0, true},
		{"-5h", 0, true},
		{"bad", 0, true},
		{"2dxyz", 0, true},
	}

	for _, tc := range cases {
		got, err := parseDuration(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseDuration(%q): expected error, got %v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseDuration(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseDuration(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestRunReportMDAndJSON(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nectar.db")

	store, err := telemetry.OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	now := time.Now().UTC()
	if err := store.WriteBatch([]telemetry.Event{
		{
			TS:         now.Add(-1 * time.Hour),
			Type:       "request",
			CampaignID: "camp-report-1",
			Protocol:   "http",
			ActorClass: "reasoning_agent",
			Tokens:     core.TokenCounts{O200k: 15000, Claude: 16500, SP: 17000},
			Estimated:  true,
		},
		{
			TS:         now.Add(-30 * time.Minute),
			Type:       "cred_redeemed",
			CampaignID: "camp-report-1",
			Protocol:   "ssh",
			ActorClass: "reasoning_agent",
			Tokens:     core.TokenCounts{O200k: 5000, Claude: 5500, SP: 5800},
			Estimated:  true,
		},
		{
			TS:         now.Add(-10 * time.Minute),
			Type:       "prompt",
			CampaignID: "camp-report-1",
			Protocol:   "ollama",
			ActorClass: "reasoning_agent",
			Fields:     map[string]any{"model": "deepseek-r1:70b", "prompt": "test prompt"},
		},
	}); err != nil {
		_ = store.Close()
		t.Fatalf("WriteBatch: %v", err)
	}
	if err := store.SaveShellSession(telemetry.ShellSession{
		SessionID:   "sess-rep-1",
		CampaignID:  "camp-report-1",
		Protocol:    "ssh",
		Username:    "root",
		AuthType:    "honey_cred",
		StartedAt:   now.Add(-29 * time.Minute),
		EndedAt:     now.Add(-25 * time.Minute),
		SummaryText: "Sesja SSH wykryła próbę pobrania.",
	}); err != nil {
		_ = store.Close()
		t.Fatalf("SaveShellSession: %v", err)
	}
	_ = store.Close()

	// Markdown report
	mdOut := filepath.Join(dir, "report.md")
	if err := runReport([]string{"--db", dbPath, "--last", "24h", "--format", "md", "--out", mdOut}); err != nil {
		t.Fatalf("runReport md: %v", err)
	}
	mdBytes, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatalf("read report.md: %v", err)
	}
	md := string(mdBytes)
	for _, want := range []string{
		"# Nectar — Raport telemetrii (24h)",
		"camp-report-1",
		"reasoning_agent",
		"sess-rep-1",
		"estimated",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown report missing %q:\n%s", want, md)
		}
	}

	// JSON report
	jsonOut := filepath.Join(dir, "report.json")
	if err := runReport([]string{"--db", dbPath, "--last", "7d", "--format", "json", "--out", jsonOut}); err != nil {
		t.Fatalf("runReport json: %v", err)
	}
	jsonBytes, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	var rep telemetry.Report
	if err := json.Unmarshal(jsonBytes, &rep); err != nil {
		t.Fatalf("unmarshal report.json: %v", err)
	}
	if rep.TotalEvents != 3 || rep.TotalCampaigns != 1 || rep.CrossProtoCampaign != 1 {
		t.Fatalf("unexpected report counts: %+v", rep)
	}
	if rep.TokensO200k != 20000 || rep.TotalPrompts != 1 || rep.TotalSessions != 1 {
		t.Fatalf("unexpected report totals: %+v", rep)
	}

	// Invalid flags
	if err := runReport([]string{"--db", dbPath, "--format", "xml"}); err == nil {
		t.Errorf("expected error for unsupported format")
	}
	if err := runReport([]string{"--db", dbPath, "--last", "invalid"}); err == nil {
		t.Errorf("expected error for invalid --last")
	}
}
