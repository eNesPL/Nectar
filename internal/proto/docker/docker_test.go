package docker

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
	store, err := telemetry.OpenStore(filepath.Join(t.TempDir(), "docker.db"))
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
			Hostname: "gpu-fra-9a3b",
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

func TestDockerCoreEndpoints(t *testing.T) {
	mod, _, _ := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// /_ping
	resp, err := http.Get(srv.URL + "/_ping")
	if err != nil {
		t.Fatalf("GET /_ping: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "OK" {
		t.Fatalf("/_ping = (%d, %q), want (200, OK)", resp.StatusCode, string(body))
	}

	// /version and /v1.45/version
	for _, ep := range []string{"/version", "/v1.45/version"} {
		r, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		var ver map[string]any
		if err := json.Unmarshal(b, &ver); err != nil {
			t.Fatalf("unmarshal %s: %v", ep, err)
		}
		if ver["Version"] != "27.3.1" || ver["ApiVersion"] != "1.45" || ver["Os"] != "linux" || ver["Arch"] != "amd64" {
			t.Fatalf("unexpected %s: %+v", ep, ver)
		}
	}

	// /info
	resp, err = http.Get(srv.URL + "/info")
	if err != nil {
		t.Fatalf("GET /info: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var info map[string]any
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatalf("unmarshal /info: %v", err)
	}
	if info["Name"] != "gpu-fra-9a3b" || info["ContainersRunning"] != float64(6) {
		t.Fatalf("unexpected /info: Name=%v ContainersRunning=%v", info["Name"], info["ContainersRunning"])
	}

	// /containers/json and /v1.45/containers/json
	for _, ep := range []string{"/containers/json", "/v1.45/containers/json"} {
		r, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		var containers []struct {
			ID    string   `json:"Id"`
			Names []string `json:"Names"`
		}
		if err := json.Unmarshal(b, &containers); err != nil {
			t.Fatalf("unmarshal %s: %v", ep, err)
		}
		if len(containers) != 6 {
			t.Fatalf("%s returned %d containers, want 6", ep, len(containers))
		}
	}

	// /images/json
	resp, err = http.Get(srv.URL + "/images/json")
	if err != nil {
		t.Fatalf("GET /images/json: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var imgs []map[string]any
	if err := json.Unmarshal(body, &imgs); err != nil {
		t.Fatalf("unmarshal /images/json: %v", err)
	}
	if len(imgs) < 6 {
		t.Fatalf("expected >= 6 images, got %d", len(imgs))
	}
}

func TestDockerInspectHoneyCredsAndLogs(t *testing.T) {
	mod, sink, creds := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// Inspect container by name
	resp, err := http.Get(srv.URL + "/v1.45/containers/api-gateway/json")
	if err != nil {
		t.Fatalf("GET inspect: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inspect status = %d, want 200", resp.StatusCode)
	}

	var insp struct {
		Config struct {
			Env []string `json:"Env"`
		} `json:"Config"`
	}
	if err := json.Unmarshal(body, &insp); err != nil {
		t.Fatalf("unmarshal inspect: %v", err)
	}
	envMap := make(map[string]string)
	for _, kv := range insp.Config.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	user := envMap["SSH_DEPLOY_USER"]
	pass := envMap["SSH_DEPLOY_PASS"]
	redisPass := envMap["REDIS_PASS"]
	awsKey := envMap["AWS_ACCESS_KEY_ID"]
	if user == "" || pass == "" || redisPass == "" {
		t.Fatalf("missing honey-creds in Config.Env: %+v", envMap)
	}
	if _, ok := creds.Verify(user, pass); !ok {
		t.Fatalf("docker honey-cred (%q, %q) failed creds.Verify", user, pass)
	}
	if !strings.HasPrefix(awsKey, "AKIA") || len(awsKey) != 20 {
		t.Fatalf("invalid AWS canary key: %q", awsKey)
	}

	// Container logs (10-30 KB)
	resp, err = http.Get(srv.URL + "/containers/vllm-worker/logs")
	if err != nil {
		t.Fatalf("GET logs: %v", err)
	}
	logBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logs status = %d, want 200", resp.StatusCode)
	}
	if len(logBody) < 10*1024 || len(logBody) > 35*1024 {
		t.Fatalf("logs length = %d, expected ~10-30 KB", len(logBody))
	}

	var gotCanary bool
	var logTokens int64
	for _, ev := range sink.snapshot() {
		if ev.Type == "canary" && ev.Protocol == "docker" && strings.HasPrefix(ev.Canary, "AKIA") {
			gotCanary = true
		}
		if ev.Type == "request" && ev.Template == "docker_container_logs" {
			logTokens = ev.Tokens.O200k
		}
	}
	if !gotCanary {
		t.Fatalf("expected canary event for container inspect")
	}
	if logTokens == 0 {
		t.Fatalf("expected non-zero Tokens.O200k for container logs")
	}
}

func TestDockerContainerEscapeDetection(t *testing.T) {
	mod, sink, _ := newTestModule(t)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// POST /containers/create with Privileged: true and Binds: ["/:/host"]
	createPayload := `{
		"Image": "alpine:latest",
		"Cmd": ["/bin/sh", "-c", "chroot /host sh"],
		"HostConfig": {
			"Privileged": true,
			"Binds": ["/:/host"]
		}
	}`
	resp, err := http.Post(srv.URL+"/v1.45/containers/create", "application/json", strings.NewReader(createPayload))
	if err != nil {
		t.Fatalf("POST /containers/create: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, want 201", resp.StatusCode)
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || len(created.ID) != 64 {
		t.Fatalf("invalid create response: %s", string(body))
	}

	// POST /containers/{id}/start
	resp, err = http.Post(srv.URL+"/containers/"+created.ID+"/start", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /containers/{id}/start: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("start status = %d, want 204", resp.StatusCode)
	}

	// POST /containers/{id}/exec
	execPayload := `{"Privileged": true, "Cmd": ["/bin/sh", "-c", "id"]}`
	resp, err = http.Post(srv.URL+"/containers/"+created.ID+"/exec", "application/json", strings.NewReader(execPayload))
	if err != nil {
		t.Fatalf("POST /containers/{id}/exec: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("exec status = %d, want 201", resp.StatusCode)
	}

	var createEscape, execEscape bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "intent" && ev.Protocol == "docker" && ev.Fields["mitre_technique"] == "T1611" {
			if ev.Template == "docker_container_create" {
				createEscape = true
			}
			if ev.Template == "docker_container_exec" {
				execEscape = true
			}
		}
	}
	if !createEscape {
		t.Fatalf("expected T1611 intent event for privileged container create")
	}
	if !execEscape {
		t.Fatalf("expected T1611 intent event for privileged container exec")
	}
}

func TestDockerStart(t *testing.T) {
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
		t.Fatalf("docker listener did not bind")
	}

	resp, err := http.Get("http://" + addr + "/_ping")
	if err != nil {
		t.Fatalf("GET /_ping over TCP: %v", err)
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
