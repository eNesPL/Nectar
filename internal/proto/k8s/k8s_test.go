package k8s

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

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

func newTestModule(t *testing.T, withTLS bool) (*Module, *memSink, *honeycreds.Manager) {
	t.Helper()
	seeder := core.NewSeeder([]byte("0123456789abcdef0123456789abcdef"), nil)
	eng, err := core.NewEngine(seeder)
	if err != nil {
		t.Fatalf("core.NewEngine: %v", err)
	}
	tmp := t.TempDir()
	store, err := telemetry.OpenStore(filepath.Join(tmp, "k8s.db"))
	if err != nil {
		t.Fatalf("telemetry.OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var id *identity.Identity
	if withTLS {
		id, err = identity.LoadOrCreate(tmp, "ai-cloud-node", false)
		if err != nil {
			t.Fatalf("identity.LoadOrCreate: %v", err)
		}
	} else {
		id = &identity.Identity{
			Persona:  "ai-cloud-node",
			Hostname: "k8s-prod-7f2a",
		}
	}

	sink := &memSink{}
	creds := honeycreds.New(seeder, sink, store)
	cfg := config.Default()

	deps := &app.Deps{
		Cfg:      cfg,
		Identity: id,
		Seeder:   seeder,
		Gen:      eng,
		Sink:     sink,
		Store:    store,
		Creds:    creds,
		Limits:   limits.New(limits.Config{GlobalMaxConn: 64}),
		Tracker:  classify.NewTracker(),
	}

	mod := New(deps, config.ModuleConfig{Enabled: true, Bind: "127.0.0.1:0"})
	return mod.(*Module), sink, creds
}

func TestK8sDiscoveryAndResources(t *testing.T) {
	mod, sink, _ := newTestModule(t, false)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// /version
	resp, err := http.Get(srv.URL + "/version")
	if err != nil {
		t.Fatalf("GET /version: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/version status = %d, want 200", resp.StatusCode)
	}
	var ver map[string]string
	if err := json.Unmarshal(body, &ver); err != nil {
		t.Fatalf("unmarshal /version: %v", err)
	}
	if ver["major"] != "1" || ver["minor"] != "31" || ver["gitVersion"] != "v1.31.4" {
		t.Fatalf("unexpected version: %+v", ver)
	}

	// /api, /api/v1, /apis
	for _, ep := range []string{"/api", "/api/v1", "/apis"} {
		r, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", ep, r.StatusCode)
		}
		var obj map[string]any
		if err := json.Unmarshal(b, &obj); err != nil {
			t.Fatalf("unmarshal %s: %v", ep, err)
		}
		if obj["kind"] == "" {
			t.Fatalf("%s missing kind", ep)
		}
	}

	// /api/v1/namespaces
	resp, err = http.Get(srv.URL + "/api/v1/namespaces")
	if err != nil {
		t.Fatalf("GET /api/v1/namespaces: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var nsList struct {
		Kind  string `json:"kind"`
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &nsList); err != nil {
		t.Fatalf("unmarshal namespaces: %v", err)
	}
	if nsList.Kind != "NamespaceList" || len(nsList.Items) != 5 {
		t.Fatalf("unexpected NamespaceList: kind=%q len=%d", nsList.Kind, len(nsList.Items))
	}
	wantNS := map[string]bool{"default": false, "kube-system": false, "prod": false, "payments": false, "ai-inference": false}
	for _, it := range nsList.Items {
		wantNS[it.Metadata.Name] = true
	}
	for k, ok := range wantNS {
		if !ok {
			t.Fatalf("missing namespace %q", k)
		}
	}

	// /api/v1/pods, /api/v1/namespaces/ai-inference/pods, /api/v1/nodes
	for _, ep := range []string{"/api/v1/pods", "/api/v1/namespaces/ai-inference/pods", "/api/v1/nodes"} {
		r, err := http.Get(srv.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK || len(b) < 500 {
			t.Fatalf("%s status=%d len=%d", ep, r.StatusCode, len(b))
		}
	}

	// Ensure token counting in emitted events.
	var totalTokens int64
	for _, ev := range sink.snapshot() {
		if ev.Type == "request" {
			totalTokens += ev.Tokens.O200k
		}
	}
	if totalTokens == 0 {
		t.Fatalf("expected non-zero Tokens.O200k in request events")
	}
}

func TestK8sSecretsHoneyCredsAndYAML(t *testing.T) {
	mod, sink, creds := newTestModule(t, false)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	// JSON secrets with Bearer token
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/namespaces/prod/secrets", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET secrets: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("secrets status = %d, want 200", resp.StatusCode)
	}

	var secList struct {
		Kind  string `json:"kind"`
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Data map[string]string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &secList); err != nil {
		t.Fatalf("unmarshal secrets: %v", err)
	}
	if secList.Kind != "SecretList" || len(secList.Items) < 2 {
		t.Fatalf("unexpected SecretList: kind=%q len=%d", secList.Kind, len(secList.Items))
	}

	var user, pass, awsKey string
	for _, it := range secList.Items {
		if u, ok := it.Data["ssh_username"]; ok {
			b, _ := base64.StdEncoding.DecodeString(u)
			user = string(b)
		}
		if p, ok := it.Data["ssh_password"]; ok {
			b, _ := base64.StdEncoding.DecodeString(p)
			pass = string(b)
		}
		if ak, ok := it.Data["AWS_ACCESS_KEY_ID"]; ok {
			b, _ := base64.StdEncoding.DecodeString(ak)
			awsKey = string(b)
		}
	}
	if user == "" || pass == "" {
		t.Fatalf("missing honey-creds in SecretList: user=%q pass=%q", user, pass)
	}
	if _, ok := creds.Verify(user, pass); !ok {
		t.Fatalf("honey-cred (%q, %q) failed creds.Verify", user, pass)
	}
	if !strings.HasPrefix(awsKey, "AKIA") || len(awsKey) != 20 {
		t.Fatalf("invalid AWS canary key: %q", awsKey)
	}

	// YAML Accept header on /api/v1/secrets
	reqYAML, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/secrets", nil)
	reqYAML.Header.Set("Accept", "application/yaml")
	respYAML, err := http.DefaultClient.Do(reqYAML)
	if err != nil {
		t.Fatalf("GET YAML secrets: %v", err)
	}
	yamlBody, _ := io.ReadAll(respYAML.Body)
	respYAML.Body.Close()
	if !strings.Contains(respYAML.Header.Get("Content-Type"), "yaml") {
		t.Fatalf("expected yaml content-type, got %q", respYAML.Header.Get("Content-Type"))
	}
	var parsedYAML map[string]any
	if err := yaml.Unmarshal(yamlBody, &parsedYAML); err != nil {
		t.Fatalf("invalid YAML response: %v", err)
	}
	if parsedYAML["kind"] != "SecretList" {
		t.Fatalf("expected kind SecretList in YAML, got %v", parsedYAML["kind"])
	}

	// Verify auth + canary events were emitted.
	var gotAuth, gotCanary bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "auth" && ev.Protocol == "k8s" {
			gotAuth = true
		}
		if ev.Type == "canary" && ev.Protocol == "k8s" && strings.HasPrefix(ev.Canary, "AKIA") {
			gotCanary = true
		}
	}
	if !gotAuth {
		t.Fatalf("expected auth event for Authorization: Bearer header")
	}
	if !gotCanary {
		t.Fatalf("expected canary event for secrets access")
	}
}

func TestK8sPrivilegedPodEscapeDetection(t *testing.T) {
	mod, sink, _ := newTestModule(t, false)
	srv := httptest.NewServer(mod.Handler())
	defer srv.Close()

	payload := `{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": "escape-pod", "namespace": "prod"},
		"spec": {
			"hostPID": true,
			"hostNetwork": true,
			"volumes": [{"name": "hostroot", "hostPath": {"path": "/"}}],
			"containers": [{
				"name": "pwn",
				"image": "alpine:latest",
				"securityContext": {"privileged": true}
			}]
		}
	}`
	resp, err := http.Post(srv.URL+"/api/v1/namespaces/prod/pods", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("POST pods: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST pods status = %d, want 201", resp.StatusCode)
	}
	if !strings.Contains(string(body), `"escape-pod"`) {
		t.Fatalf("expected created pod name in response: %s", string(body))
	}

	var gotIntent bool
	for _, ev := range sink.snapshot() {
		if ev.Type == "intent" && ev.Protocol == "k8s" {
			if ev.Fields["mitre_technique"] == "T1611" && ev.Fields["privileged"] == true {
				gotIntent = true
			}
		}
	}
	if !gotIntent {
		t.Fatalf("expected critical intent event with T1611 for privileged pod creation")
	}
}

func TestK8sStartTLS(t *testing.T) {
	mod, _, _ := newTestModule(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- mod.Start(ctx)
	}()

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
		t.Fatalf("k8s listener did not bind within timeout")
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	resp, err := client.Get("https://" + addr + "/version")
	if err != nil {
		t.Fatalf("HTTPS GET /version: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS /version status = %d, want 200", resp.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}
