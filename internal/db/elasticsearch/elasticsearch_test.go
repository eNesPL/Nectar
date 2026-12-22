package elasticsearch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

type captureSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *captureSink) Emit(e telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *captureSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func newTestDeps(t *testing.T, maskPasswords bool) (*app.Deps, *captureSink, *telemetry.Store) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Privacy.MaskPasswords = maskPasswords

	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210"))
	eng, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	sink := &captureSink{}
	store, err := telemetry.OpenStore(filepath.Join(dir, "nectar.db"))
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	creds := honeycreds.New(seeder, sink, store)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       10,
		MaxConnPerSubnet24: 50,
		GlobalMaxConn:      100,
		MaxLongStreams:     50,
	})
	id := &identity.Identity{
		Persona:  "web-app-stack",
		Hostname: "es-prod-01.acme.internal",
		Domain:   "acme.internal",
	}

	deps := &app.Deps{
		Cfg:      cfg,
		Identity: id,
		Seeder:   seeder,
		Gen:      eng,
		Sink:     sink,
		Store:    store,
		Creds:    creds,
		Limits:   lim,
		Tracker:  classify.NewTracker(),
	}
	return deps, sink, store
}

func TestRootBannerAndClusterHealth(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true, Port: 9200}).(*Module)
	if mod.Name() != "elasticsearch" {
		t.Fatalf("Name() = %q, want elasticsearch", mod.Name())
	}

	// GET /
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.10:42311"
	rec := httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("missing X-Elastic-Product header")
	}

	var banner struct {
		Name        string `json:"name"`
		ClusterName string `json:"cluster_name"`
		ClusterUUID string `json:"cluster_uuid"`
		Version     struct {
			Number string `json:"number"`
		} `json:"version"`
		Tagline string `json:"tagline"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &banner); err != nil {
		t.Fatalf("unmarshal banner: %v", err)
	}
	if banner.Name != "es-prod-01.acme.internal" {
		t.Errorf("banner.Name = %q, want es-prod-01.acme.internal", banner.Name)
	}
	if banner.Version.Number != "8.15.2" {
		t.Errorf("banner.Version.Number = %q, want 8.15.2", banner.Version.Number)
	}
	if banner.Tagline != "You Know, for Search" {
		t.Errorf("banner.Tagline = %q, want You Know, for Search", banner.Tagline)
	}
	if banner.ClusterName == "" || banner.ClusterUUID == "" {
		t.Errorf("expected non-empty cluster_name and cluster_uuid: %+v", banner)
	}

	// GET /_cluster/health
	req = httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	req.RemoteAddr = "198.51.100.10:42312"
	rec = httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_cluster/health status = %d, want 200", rec.Code)
	}
	var health struct {
		Status        string `json:"status"`
		NumberOfNodes int    `json:"number_of_nodes"`
		ActiveShards  int    `json:"active_shards"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health.Status != "green" || health.NumberOfNodes != 3 || health.ActiveShards <= 0 {
		t.Fatalf("unexpected cluster health: %+v", health)
	}

	// Verify recon events emitted.
	events := sink.snapshot()
	reconCount := 0
	for _, ev := range events {
		if ev.Type == "db_query" && ev.Protocol == "elasticsearch" && ev.Fields["query_class"] == "recon" {
			reconCount++
		}
	}
	if reconCount < 2 {
		t.Fatalf("expected >= 2 recon db_query events, got %d", reconCount)
	}
}

func TestCatIndicesTextAndJSON(t *testing.T) {
	deps, _, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	wantIndices := []string{
		"prod-logs-2026.12",
		"billing-events",
		"k8s-audit",
		"vault-secrets",
		"customer-pii",
	}

	// Plain text table
	req := httptest.NewRequest(http.MethodGet, "/_cat/indices?v", nil)
	rec := httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_cat/indices?v status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, idx := range wantIndices {
		if !strings.Contains(body, idx) {
			t.Errorf("text /_cat/indices missing index %q", idx)
		}
	}

	// JSON format
	req = httptest.NewRequest(http.MethodGet, "/_cat/indices?format=json", nil)
	rec = httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_cat/indices?format=json status = %d, want 200", rec.Code)
	}
	var rows []map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("unmarshal /_cat/indices?format=json: %v", err)
	}
	if len(rows) != len(wantIndices) {
		t.Fatalf("got %d indices, want %d", len(rows), len(wantIndices))
	}
	seen := make(map[string]bool)
	for _, row := range rows {
		seen[row["index"]] = true
	}
	for _, idx := range wantIndices {
		if !seen[idx] {
			t.Errorf("json /_cat/indices missing index %q", idx)
		}
	}
}

func TestSearchLargeDeterministicJSONWithHoneyCred(t *testing.T) {
	deps, _, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	doSearch := func(path string) []byte {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"query":{"match_all":{}}}`))
		req.RemoteAddr = "203.0.113.55:51000"
		rec := httptest.NewRecorder()
		mod.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s status = %d, want 200", path, rec.Code)
		}
		return rec.Body.Bytes()
	}

	body1 := doSearch("/_all/_search")
	if !json.Valid(body1) {
		t.Fatalf("search response is not valid JSON")
	}
	if len(body1) < 10*1024 || len(body1) > 45*1024 {
		t.Fatalf("search response size = %d bytes, expected ~10-40 KB", len(body1))
	}

	var parsed struct {
		Hits struct {
			Hits []struct {
				Index  string         `json:"_index"`
				ID     string         `json:"_id"`
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(body1, &parsed); err != nil {
		t.Fatalf("unmarshal search: %v", err)
	}
	if len(parsed.Hits.Hits) == 0 {
		t.Fatalf("expected non-empty hits.hits")
	}

	// Verify injected honey-cred in hit 0.
	credsMap, ok := parsed.Hits.Hits[0].Source["credentials"].(map[string]any)
	if !ok {
		t.Fatalf("expected credentials object in hit 0 _source")
	}
	user, _ := credsMap["username"].(string)
	pass, _ := credsMap["password"].(string)
	if user == "" || pass == "" {
		t.Fatalf("expected non-empty honey-cred username/password, got %q / %q", user, pass)
	}
	if _, ok := deps.Creds.Verify(user, pass); !ok {
		t.Fatalf("injected credential (%q, %q) failed honeycreds.Verify", user, pass)
	}

	// Verify determinism of IDs across repeated calls.
	body2 := doSearch("/_all/_search")
	var parsed2 struct {
		Hits struct {
			Hits []struct {
				ID string `json:"_id"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(body2, &parsed2); err != nil {
		t.Fatalf("unmarshal search 2: %v", err)
	}
	if parsed.Hits.Hits[0].ID != parsed2.Hits.Hits[0].ID {
		t.Fatalf("expected deterministic hit IDs, got %q vs %q", parsed.Hits.Hits[0].ID, parsed2.Hits.Hits[0].ID)
	}
}

func TestScriptFieldsAndRuntimeMappingsRCE(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	cases := []struct {
		name string
		body string
	}{
		{
			name: "script_fields_painless",
			body: `{"query":{"match_all":{}},"script_fields":{"pwn":{"script":{"lang":"painless","source":"Runtime.getRuntime().exec('id')"}}}}`,
		},
		{
			name: "runtime_mappings",
			body: `{"runtime_mappings":{"evil":{"type":"keyword"}},"fields":["evil"]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/vault-secrets/_search", strings.NewReader(tc.body))
			req.RemoteAddr = "198.51.100.77:44001"
			rec := httptest.NewRecorder()
			mod.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
		})
	}

	rceEvents := 0
	for _, ev := range sink.snapshot() {
		if ev.Type == "db_query" && ev.Protocol == "elasticsearch" && ev.Fields["query_class"] == "rce" {
			rceEvents++
		}
	}
	if rceEvents != len(cases) {
		t.Fatalf("expected %d rce db_query events, got %d", len(cases), rceEvents)
	}
}

func TestDeleteIndexDropAndRansom(t *testing.T) {
	deps, sink, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	// DELETE /_all -> drop
	req := httptest.NewRequest(http.MethodDelete, "/_all", nil)
	req.RemoteAddr = "198.51.100.88:44100"
	rec := httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /_all status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"acknowledged":true`) {
		t.Fatalf("unexpected DELETE /_all body: %s", rec.Body.String())
	}

	// DELETE /read_me_to_recover -> ransom
	req = httptest.NewRequest(http.MethodDelete, "/read_me_to_recover", nil)
	req.RemoteAddr = "198.51.100.88:44101"
	rec = httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /read_me_to_recover status = %d, want 200", rec.Code)
	}

	var sawDrop, sawRansom bool
	for _, ev := range sink.snapshot() {
		if ev.Type != "db_query" || ev.Protocol != "elasticsearch" {
			continue
		}
		if ev.Fields["query_class"] == "drop" {
			sawDrop = true
		}
		if ev.Fields["query_class"] == "ransom" {
			sawRansom = true
		}
	}
	if !sawDrop || !sawRansom {
		t.Fatalf("expected drop=%v and ransom=%v", sawDrop, sawRansom)
	}
}

func TestBasicAuthHoneyCredRedemptionAndMasking(t *testing.T) {
	deps, sink, store := newTestDeps(t, true)
	mod := New(deps, config.ModuleConfig{Enabled: true}).(*Module)

	// Issue honey-cred from HTTP, then redeem it over Elasticsearch Basic Auth.
	cred := deps.Creds.Issue("http:ja4_campaign_es", "iphash_origin", "http")

	req := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	req.RemoteAddr = "203.0.113.99:55123"
	req.SetBasicAuth(cred.Username, cred.Password)
	rec := httptest.NewRecorder()
	mod.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var sawAuth, sawRedeemed bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "elasticsearch" {
			sawAuth = true
			if ev.Fields["auth_type"] != "honey_cred" {
				t.Errorf("auth_type = %v, want honey_cred", ev.Fields["auth_type"])
			}
			if ev.Fields["password_masked"] != true {
				t.Errorf("expected password_masked=true when MaskPasswords is enabled")
			}
			if _, hasRaw := ev.Fields["password"]; hasRaw {
				t.Errorf("raw password should not be logged when MaskPasswords is enabled")
			}
			if ev.CampaignID != cred.CampaignID {
				t.Errorf("auth CampaignID = %q, want %q", ev.CampaignID, cred.CampaignID)
			}
		}
		if ev.Type == "cred_redeemed" && ev.Protocol == "elasticsearch" {
			sawRedeemed = true
		}
	}
	if !sawAuth || !sawRedeemed {
		t.Fatalf("expected sawAuth=%v and sawRedeemed=%v", sawAuth, sawRedeemed)
	}

	camps, err := store.ListCampaigns(10)
	if err != nil {
		t.Fatalf("ListCampaigns: %v", err)
	}
	foundES := false
	for _, camp := range camps {
		if camp.CampaignID != cred.CampaignID {
			continue
		}
		for _, p := range camp.ProtocolsTouched {
			if p == "elasticsearch" {
				foundES = true
				break
			}
		}
	}
	if !foundES {
		t.Fatalf("expected elasticsearch in campaign %q protocols_touched, got %+v", cred.CampaignID, camps)
	}
}

func TestStartAndStopListener(t *testing.T) {
	deps, _, _ := newTestDeps(t, false)
	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"}).(*Module)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for mod.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	addr := mod.Addr()
	if addr == "" {
		cancel()
		t.Fatalf("module did not bind address in time")
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		cancel()
		t.Fatalf("GET http://%s/: %v", addr, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "You Know, for Search") {
		cancel()
		t.Fatalf("unexpected response: status=%d body=%s", resp.StatusCode, string(body))
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Start did not exit after cancel")
	}
}
