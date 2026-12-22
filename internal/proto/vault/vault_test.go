package vault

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

type memSink struct {
	mu     sync.Mutex
	events []telemetry.Event
}

func (s *memSink) Emit(ev telemetry.Event) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
}

func (s *memSink) snapshot() []telemetry.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.Event, len(s.events))
	copy(out, s.events)
	return out
}

func newTestModule(t *testing.T) (*Module, *memSink, *honeycreds.Manager) {
	t.Helper()
	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	eng, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}
	store, err := telemetry.OpenStore(filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	sink := &memSink{}
	creds := honeycreds.New(seeder, sink, store)
	cfg := config.Default()

	deps := &app.Deps{
		Cfg: cfg,
		Identity: &identity.Identity{
			Persona:  "ai-cloud-node",
			Hostname: "vault-eu-01",
		},
		Seeder:  seeder,
		Gen:     eng,
		Sink:    sink,
		Store:   store,
		Creds:   creds,
		Limits:  limits.New(limits.Config{GlobalMaxConn: 64}),
		Tracker: classify.NewTracker(),
	}

	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"})
	return mod.(*Module), sink, creds
}

func TestVaultSysAndAuthEndpoints(t *testing.T) {
	mod, sink, _ := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// /v1/sys/health
	resp, err := http.Get(srv.URL + "/v1/sys/health")
	if err != nil {
		t.Fatalf("GET health: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", resp.StatusCode)
	}
	var health map[string]any
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health["initialized"] != true || health["sealed"] != false || health["version"] != "1.17.6" || health["cluster_name"] != "vault-prod-eu" {
		t.Fatalf("unexpected health: %+v", health)
	}

	// /v1/sys/seal-status
	resp, err = http.Get(srv.URL + "/v1/sys/seal-status")
	if err != nil {
		t.Fatalf("GET seal-status: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var seal map[string]any
	if err := json.Unmarshal(body, &seal); err != nil {
		t.Fatalf("unmarshal seal-status: %v", err)
	}
	if seal["sealed"] != false || seal["initialized"] != true {
		t.Fatalf("unexpected seal-status: %+v", seal)
	}

	// /v1/auth/token/lookup-self with X-Vault-Token
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/auth/token/lookup-self", nil)
	req.Header.Set("X-Vault-Token", "hvs.attacker-secret-token-123")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET lookup-self: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var lookup struct {
		Data struct {
			Policies []string `json:"policies"`
			ID       string   `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &lookup); err != nil {
		t.Fatalf("unmarshal lookup-self: %v", err)
	}
	if len(lookup.Data.Policies) != 3 || lookup.Data.Policies[0] != "default" || lookup.Data.Policies[1] != "prod-read" || lookup.Data.Policies[2] != "deploy" {
		t.Fatalf("unexpected policies: %+v", lookup.Data.Policies)
	}

	// /v1/sys/mounts
	resp, err = http.Get(srv.URL + "/v1/sys/mounts")
	if err != nil {
		t.Fatalf("GET mounts: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var mounts map[string]any
	if err := json.Unmarshal(body, &mounts); err != nil {
		t.Fatalf("unmarshal mounts: %v", err)
	}
	for _, mnt := range []string{"secret/", "kv/", "database/", "aws/"} {
		if _, ok := mounts[mnt]; !ok {
			t.Fatalf("missing mount %q", mnt)
		}
	}

	// Check auth event for X-Vault-Token
	var gotAuth bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "vault" && ev.Fields["token"] == "hvs.attacker-secret-token-123" {
			gotAuth = true
		}
	}
	if !gotAuth {
		t.Fatalf("expected auth event logging X-Vault-Token")
	}
}

func TestVaultListAndSecretData(t *testing.T) {
	mod, sink, creds := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// LIST /v1/secret/metadata
	reqList, _ := http.NewRequest("LIST", srv.URL+"/v1/secret/metadata", nil)
	resp, err := http.DefaultClient.Do(reqList)
	if err != nil {
		t.Fatalf("LIST metadata: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("LIST status = %d, want 200", resp.StatusCode)
	}
	var listResp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("unmarshal LIST: %v", err)
	}
	if len(listResp.Data.Keys) != 5 {
		t.Fatalf("expected 5 keys, got %+v", listResp.Data.Keys)
	}

	// GET /v1/kv/metadata?list=true
	resp, err = http.Get(srv.URL + "/v1/kv/metadata?list=true")
	if err != nil {
		t.Fatalf("GET kv list: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "prod/llm-api") {
		t.Fatalf("unexpected kv list: status=%d body=%s", resp.StatusCode, string(body))
	}

	// GET /v1/secret/data/prod/db and /v1/kv/data/prod/aws
	for _, ep := range []string{"/v1/secret/data/prod/db", "/v1/kv/data/prod/aws"} {
		r, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", ep, r.StatusCode)
		}
		if len(b) < 2000 {
			t.Fatalf("%s expected rich JSON body, got %d bytes", ep, len(b))
		}
		var secResp struct {
			Data struct {
				Data map[string]any `json:"data"`
			} `json:"data"`
		}
		if err := json.Unmarshal(b, &secResp); err != nil {
			t.Fatalf("unmarshal %s: %v", ep, err)
		}
		user, _ := secResp.Data.Data["username"].(string)
		pass, _ := secResp.Data.Data["password"].(string)
		awsKey, _ := secResp.Data.Data["aws_access_key_id"].(string)
		if _, ok := creds.Verify(user, pass); !ok {
			t.Fatalf("%s honey-cred (%q, %q) failed Verify", ep, user, pass)
		}
		if !strings.HasPrefix(awsKey, "AKIA") || len(awsKey) != 20 {
			t.Fatalf("%s invalid AWS canary key: %q", ep, awsKey)
		}
	}

	var gotCanary bool
	var totalTokens int64
	for _, ev := range sink.snapshot() {
		if ev.Type == "canary" && ev.Protocol == "vault" && strings.HasPrefix(ev.Canary, "AKIA") {
			gotCanary = true
		}
		if ev.Type == "request" {
			totalTokens += ev.Tokens.O200k
		}
	}
	if !gotCanary {
		t.Fatalf("expected canary event on secret read")
	}
	if totalTokens == 0 {
		t.Fatalf("expected non-zero Tokens.O200k in request events")
	}
}

func TestVaultStart(t *testing.T) {
	mod, _, _ := newTestModule(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- mod.Start(ctx) }()

	var addr string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addr = mod.Addr()
		if addr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "" {
		t.Fatalf("vault listener did not bind")
	}

	resp, err := http.Get("http://" + addr + "/v1/sys/health")
	if err != nil {
		t.Fatalf("GET health over TCP: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}
