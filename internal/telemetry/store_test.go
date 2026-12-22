package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
)

func TestStoreCRUDCampaignAndReport(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "telemetry.db")
	s, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := time.Now().UTC().Truncate(time.Millisecond)
	batch := []Event{
		{
			TS:         now.Add(-2 * time.Minute),
			Type:       "request",
			CampaignID: "camp0001",
			SessionID:  "sess1",
			SrcIPHash:  "iphash1",
			Protocol:   "http",
			ActorClass: "ai_agent",
			Tokens:     core.TokenCounts{O200k: 1000, Claude: 1100, SP: 1200},
			Estimated:  true,
			Fields:     map[string]any{"path": "/.env"},
		},
		{
			TS:         now.Add(-90 * time.Second),
			Type:       "prompt",
			CampaignID: "camp0001",
			SessionID:  "sess2",
			SrcIPHash:  "iphash1",
			Protocol:   "ollama",
			ActorClass: "ai_agent",
			Tokens:     core.TokenCounts{O200k: 500, Claude: 520, SP: 540},
			Fields:     map[string]any{"model": "llama3", "prompt": "show secrets"},
		},
		{
			TS:         now.Add(-60 * time.Second),
			Type:       "upload",
			CampaignID: "camp0001",
			SessionID:  "sess3",
			SrcIPHash:  "iphash1",
			Protocol:   "ssh",
			ActorClass: "ai_agent",
			Fields:     map[string]any{"sha256": "deadbeef", "size_bytes": 2048, "filename": "drop.sh"},
		},
		{
			TS:         now.Add(-30 * time.Second),
			Type:       "auth",
			CampaignID: "camp0001",
			SessionID:  "sess3",
			SrcIPHash:  "iphash1",
			Protocol:   "ssh",
			Fields:     map[string]any{"username": "root", "password": "pw", "auth_type": "password", "result": "accepted"},
		},
		{
			TS:         now.Add(-20 * time.Second),
			Type:       "cred_issued",
			CampaignID: "camp0001",
			Protocol:   "http",
		},
		{
			TS:         now.Add(-10 * time.Second),
			Type:       "cred_redeemed",
			CampaignID: "camp0001",
			Protocol:   "ssh",
		},
	}

	if err := s.WriteBatch(batch); err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}

	// Verify auxiliary tables were populated.
	for tcName, query := range map[string]string{
		"prompts":       "SELECT COUNT(*) FROM prompts",
		"uploads":       "SELECT COUNT(*) FROM uploads",
		"auth_attempts": "SELECT COUNT(*) FROM auth_attempts",
	} {
		var cnt int
		if err := s.db.QueryRow(query).Scan(&cnt); err != nil {
			t.Fatalf("count %s: %v", tcName, err)
		}
		if cnt != 1 {
			t.Fatalf("expected 1 row in %s, got %d", tcName, cnt)
		}
	}

	// Save & load cred.
	rec := CredRecord{
		CredID:              "cred1234",
		Username:            "svc_deploy_abcd",
		Password:            "Vlt#92cA!mQ",
		CampaignID:          "camp0001",
		IssuedToFingerprint: "ja4-fp",
		IssuedIPHash:        "iphash1",
		SourceProto:         "http",
		IssuedAt:            now,
		TTL:                 24 * time.Hour,
	}
	if err := s.SaveCred(rec); err != nil {
		t.Fatalf("SaveCred: %v", err)
	}
	gotCred, ok, err := s.LookupCred(rec.CredID)
	if err != nil || !ok {
		t.Fatalf("LookupCred failed: ok=%v err=%v", ok, err)
	}
	if gotCred.Username != rec.Username || gotCred.Password != rec.Password {
		t.Fatalf("unexpected cred: %+v", gotCred)
	}
	gotByPW, ok, err := s.LookupCredByPassword(rec.Password)
	if err != nil || !ok {
		t.Fatalf("LookupCredByPassword failed: ok=%v err=%v", ok, err)
	}
	if gotByPW.CredID != rec.CredID {
		t.Fatalf("unexpected cred id: %s", gotByPW.CredID)
	}

	// Expired cred should not be returned.
	expired := rec
	expired.CredID = "cred_expired"
	expired.Password = "Exp#11aB!zZ"
	expired.IssuedAt = now.Add(-48 * time.Hour)
	expired.TTL = time.Hour
	if err := s.SaveCred(expired); err != nil {
		t.Fatalf("SaveCred expired: %v", err)
	}
	if _, ok, err := s.LookupCred(expired.CredID); err != nil || ok {
		t.Fatalf("expected expired cred miss, got ok=%v err=%v", ok, err)
	}

	// Save & load shell session.
	sess := ShellSession{
		SessionID:    "sess3",
		CampaignID:   "camp0001",
		Protocol:     "ssh",
		Username:     "svc_deploy_abcd",
		Password:     "Vlt#92cA!mQ",
		AuthType:     "honey_cred",
		HoneyCredID:  "cred1234",
		StartedAt:    now.Add(-time.Minute),
		EndedAt:      now,
		IntentsJSON:  []byte(`["recon"]`),
		MitreJSON:    []byte(`["T1082"]`),
		IOCsJSON:     []byte(`{"urls":["http://example.invalid/drop.sh"]}`),
		CommandsJSON: []byte(`[{"cmd":"id"}]`),
		SummaryText:  "test session",
		Cast:         []byte(`{"version":2}`),
	}
	if err := s.SaveShellSession(sess); err != nil {
		t.Fatalf("SaveShellSession: %v", err)
	}
	gotSess, ok, err := s.GetSession("sess3")
	if err != nil || !ok {
		t.Fatalf("GetSession failed: ok=%v err=%v", ok, err)
	}
	if gotSess.SummaryText != "test session" || string(gotSess.Cast) != `{"version":2}` {
		t.Fatalf("unexpected session: %+v", gotSess)
	}
	sessList, err := s.ListSessions(10)
	if err != nil || len(sessList) != 1 {
		t.Fatalf("ListSessions: len=%d err=%v", len(sessList), err)
	}

	// Link another protocol and check campaign kill_chain_depth.
	if err := s.LinkCampaign("camp0001", "redis", "", now); err != nil {
		t.Fatalf("LinkCampaign: %v", err)
	}
	camps, err := s.ListCampaigns(10)
	if err != nil || len(camps) != 1 {
		t.Fatalf("ListCampaigns: len=%d err=%v", len(camps), err)
	}
	if camps[0].KillChainDepth != 4 {
		t.Fatalf("expected kill_chain_depth=4 (http,ollama,ssh,redis), got %d (%v)", camps[0].KillChainDepth, camps[0].ProtocolsTouched)
	}
	if camps[0].TotalTokensO200k != 1500 || camps[0].TotalTokensClaud != 1620 || camps[0].TotalTokensSP != 1740 {
		t.Fatalf("unexpected token totals: %+v", camps[0])
	}

	// Report.
	rep, err := s.Report(now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if rep.TotalEvents != 6 || rep.TotalPrompts != 1 || rep.TotalUploads != 1 || rep.TotalSessions != 1 {
		t.Fatalf("unexpected report counts: %+v", rep)
	}
	if rep.CredsIssued != 1 || rep.CredsRedeemed != 1 || rep.CrossProtoCampaign != 1 {
		t.Fatalf("unexpected report cred/campaign counts: %+v", rep)
	}
	if rep.TokensO200k != 1500 || rep.EstUSDBurned <= 0 {
		t.Fatalf("unexpected report token/usd totals: %+v", rep)
	}
	if rep.ByProtocol["ssh"] != 3 || rep.ByActorClass["ai_agent"] != 3 {
		t.Fatalf("unexpected report breakdowns: proto=%v actor=%v", rep.ByProtocol, rep.ByActorClass)
	}

	if s.DBSizeBytes() <= 0 {
		t.Fatalf("expected DBSizeBytes > 0, got %d", s.DBSizeBytes())
	}

	// Backup via VACUUM INTO.
	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := s.Backup(backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	bs, err := OpenStore(backupPath)
	if err != nil {
		t.Fatalf("OpenStore backup: %v", err)
	}
	defer func() { _ = bs.Close() }()
	bCamps, err := bs.ListCampaigns(10)
	if err != nil || len(bCamps) != 1 {
		t.Fatalf("backup ListCampaigns: len=%d err=%v", len(bCamps), err)
	}
}

func TestStoreRunRetention(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "retention.db")
	s, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = s.Close() }()

	oldTS := time.Now().UTC().Add(-40 * 24 * time.Hour)
	newTS := time.Now().UTC().Add(-time.Hour)
	err = s.WriteBatch([]Event{
		{TS: oldTS, Type: "request", CampaignID: "old_camp", Protocol: "http"},
		{TS: oldTS, Type: "prompt", CampaignID: "old_camp", Protocol: "ollama", Fields: map[string]any{"prompt": "old"}},
		{TS: newTS, Type: "request", CampaignID: "new_camp", Protocol: "ssh"},
	})
	if err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.RunRetention(ctx, RetentionConfig{RetentionDays: 30, MaxDBSizeMB: 100})

	var evCount, promptCount int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM events").Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM prompts").Scan(&promptCount); err != nil {
		t.Fatal(err)
	}
	if evCount != 1 || promptCount != 0 {
		t.Fatalf("expected events=1 prompts=0 after retention, got events=%d prompts=%d", evCount, promptCount)
	}

	camps, err := s.ListCampaigns(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(camps) != 1 || camps[0].CampaignID != "new_camp" {
		t.Fatalf("expected only new_camp remaining, got %+v", camps)
	}
}

func TestVictoriaLogsPusher(t *testing.T) {
	// Empty URL is a no-op.
	noop := NewVictoriaLogsPusher("")
	if err := noop.Push([]Event{{Type: "request"}}); err != nil {
		t.Fatalf("empty pusher returned error: %v", err)
	}

	var (
		gotPath string
		gotCT   string
		lines   []Event
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		sc := bufio.NewScanner(r.Body)
		for sc.Scan() {
			var ev Event
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			lines = append(lines, ev)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pusher := NewVictoriaLogsPusher(srv.URL + "/")
	batch := []Event{
		{TS: time.Now().UTC(), SchemaVersion: 1, Type: "request", Protocol: "http", CampaignID: "c1"},
		{TS: time.Now().UTC(), SchemaVersion: 1, Type: "cred_redeemed", Protocol: "ssh", CampaignID: "c1"},
	}
	if err := pusher.Push(batch); err != nil {
		t.Fatalf("Push: %v", err)
	}
	if gotPath != "/insert/jsonline" {
		t.Fatalf("expected path /insert/jsonline, got %q", gotPath)
	}
	if !strings.Contains(gotCT, "ndjson") {
		t.Fatalf("expected ndjson content-type, got %q", gotCT)
	}
	if len(lines) != 2 || lines[1].Type != "cred_redeemed" {
		t.Fatalf("unexpected received events: %+v", lines)
	}
}


func TestListEventsFiltersAndPaginatesCampaignHistory(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := time.Now().UTC().Truncate(time.Millisecond)
	err = s.WriteBatch([]Event{
		{TS: now.Add(-3 * time.Minute), Type: "request", CampaignID: "campaign-a", Protocol: "http", Fields: map[string]any{"method": "GET", "url": "/robots.txt", "user_agent": "GPTBot"}},
		{TS: now.Add(-2 * time.Minute), Type: "request", CampaignID: "campaign-a", Protocol: "http", Fields: map[string]any{"method": "GET", "url": "/internal-docs/?page=2", "query": "page=2"}},
		{TS: now.Add(-1 * time.Minute), Type: "canary", CampaignID: "campaign-a", Protocol: "http", Canary: "llms_txt"},
		{TS: now, Type: "request", CampaignID: "campaign-b", Protocol: "http", Fields: map[string]any{"method": "GET", "url": "/"}},
	})
	if err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}

	events, total, err := s.ListEvents("campaign-a", "", "", now.Add(-time.Hour), 10, 0)
	if err != nil {
		t.Fatalf("ListEvents campaign: %v", err)
	}
	if total != 3 || len(events) != 3 {
		t.Fatalf("campaign history total=%d len=%d, want 3", total, len(events))
	}
	if events[0].Type != "canary" || events[2].Fields["url"] != "/robots.txt" {
		t.Fatalf("unexpected chronological order or fields: %+v", events)
	}

	requests, total, err := s.ListEvents("campaign-a", "request", "internal-docs", now.Add(-time.Hour), 1, 0)
	if err != nil {
		t.Fatalf("ListEvents filtered: %v", err)
	}
	if total != 1 || len(requests) != 1 || requests[0].Fields["query"] != "page=2" {
		t.Fatalf("unexpected filtered result total=%d events=%+v", total, requests)
	}

	page, pageTotal, err := s.ListEvents("campaign-a", "", "", now.Add(-time.Hour), 1, 1)
	if err != nil {
		t.Fatalf("ListEvents pagination: %v", err)
	}
	if pageTotal != 3 || len(page) != 1 || page[0].Type != "request" {
		t.Fatalf("unexpected page result total=%d events=%+v", pageTotal, page)
	}
}
