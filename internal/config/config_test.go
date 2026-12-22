package config

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultValid(t *testing.T) {
	cfg := Default()
	if err := Validate(cfg); err != nil {
		t.Fatalf("Default() failed validation: %v", err)
	}
	if cfg.Persona != "ai-cloud-node" {
		t.Errorf("Persona = %q, want ai-cloud-node", cfg.Persona)
	}
	if cfg.DataDir != "/data" {
		t.Errorf("DataDir = %q, want /data", cfg.DataDir)
	}
	if cfg.Telemetry.RingSize != 8192 {
		t.Errorf("RingSize = %d, want 8192", cfg.Telemetry.RingSize)
	}
	if cfg.Retention.RetentionDays != 30 || cfg.Retention.MaxDBSizeMB != 500 || cfg.Retention.MaxQuarantineMB != 256 {
		t.Errorf("unexpected retention defaults: %+v", cfg.Retention)
	}
	if cfg.Limits.GlobalMaxConn != 3000 || cfg.Limits.MaxLongStreams != 300 {
		t.Errorf("unexpected limits defaults: %+v", cfg.Limits)
	}
	if cfg.Limits.MaxConnectionDuration.HTTP != 30*time.Second ||
		cfg.Limits.MaxConnectionDuration.Stream != 5*time.Minute ||
		cfg.Limits.MaxConnectionDuration.SSH != 10*time.Minute {
		t.Errorf("unexpected max_connection_duration: %+v", cfg.Limits.MaxConnectionDuration)
	}
	if cfg.UI.Bind != "127.0.0.1:9090" {
		t.Errorf("UI.Bind = %q, want 127.0.0.1:9090", cfg.UI.Bind)
	}
	if w := Warnings(cfg); len(w) != 0 {
		t.Errorf("Default() produced unexpected warnings: %v", w)
	}
}

func TestLoadMergesWithDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw := `
persona: web-app-stack
data_dir: /tmp/nectar
limits:
  global_max_conn: 1500
  max_connection_duration:
    http: 45s
modules:
  ssh:
    port: 2202
    auth_mode: honey_creds_priority
  mysql:
    enabled: true
    port: 3306
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Persona != "web-app-stack" {
		t.Errorf("Persona = %q, want web-app-stack", cfg.Persona)
	}
	if cfg.Limits.GlobalMaxConn != 1500 {
		t.Errorf("GlobalMaxConn = %d, want 1500", cfg.Limits.GlobalMaxConn)
	}
	if cfg.Limits.MaxConnPerIP != 10 {
		t.Errorf("MaxConnPerIP default lost: got %d", cfg.Limits.MaxConnPerIP)
	}
	if cfg.Limits.MaxConnectionDuration.HTTP != 45*time.Second ||
		cfg.Limits.MaxConnectionDuration.SSH != 10*time.Minute {
		t.Errorf("duration merge wrong: %+v", cfg.Limits.MaxConnectionDuration)
	}
	ssh := cfg.Modules["ssh"]
	if !ssh.Enabled || ssh.Port != 2202 || ssh.AuthMode != AuthModeHoneyCredsPriority || ssh.FakeFailuresBeforeAccept != 1 {
		t.Errorf("ssh merge wrong: %+v", ssh)
	}
	mysql := cfg.Modules["mysql"]
	if !mysql.Enabled || mysql.Port != 3306 {
		t.Errorf("mysql merge wrong: %+v", mysql)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"empty persona", func(c *Config) { c.Persona = "" }},
		{"unknown persona", func(c *Config) { c.Persona = "windows-xp-pro" }},
		{"empty data_dir", func(c *Config) { c.DataDir = "" }},
		{"zero ring_size", func(c *Config) { c.Telemetry.RingSize = 0 }},
		{"zero retention_days", func(c *Config) { c.Retention.RetentionDays = 0 }},
		{"zero max_db_size_mb", func(c *Config) { c.Retention.MaxDBSizeMB = 0 }},
		{"zero max_quarantine_mb", func(c *Config) { c.Retention.MaxQuarantineMB = 0 }},
		{"zero global_max_conn", func(c *Config) { c.Limits.GlobalMaxConn = 0 }},
		{"zero http duration", func(c *Config) { c.Limits.MaxConnectionDuration.HTTP = 0 }},
		{"invalid port high", func(c *Config) { c.Modules["redis"] = ModuleConfig{Enabled: true, Port: 70000} }},
		{"invalid http ports", func(c *Config) { c.Modules["http"] = ModuleConfig{Enabled: true, Ports: []int{0}} }},
		{"invalid ssh auth_mode", func(c *Config) {
			c.Modules["ssh"] = ModuleConfig{Enabled: true, Port: 2222, AuthMode: "allow_all"}
		}},
		{"negative fake failures", func(c *Config) {
			c.Modules["ssh"] = ModuleConfig{Enabled: true, Port: 2222, AuthMode: AuthModeAcceptRootAny, FakeFailuresBeforeAccept: -1}
		}},
		{"invalid ui bind", func(c *Config) { c.UI.Bind = "bad-bind" }},
		{"invalid ui port", func(c *Config) { c.UI.Bind = "127.0.0.1:99999" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := Validate(cfg); err == nil {
				t.Errorf("%s: expected validation error, got nil", tc.name)
			}
		})
	}
}

func TestWarningsForPersonaMismatch(t *testing.T) {
	cfg := Default()
	cfg.Persona = "iot-edge-gateway"
	// Default enables ollama/mcp/openai/ssh/redis which are outside iot-edge-gateway.
	warnings := Warnings(cfg)
	if len(warnings) == 0 {
		t.Fatalf("expected warnings for mismatched modules, got none")
	}
	joined := strings.Join(warnings, "\n")
	for _, mod := range []string{"mcp", "ollama", "openai", "redis", "ssh"} {
		if !strings.Contains(joined, mod) {
			t.Errorf("expected warning mentioning %q, got:\n%s", mod, joined)
		}
	}

	// Custom persona suppresses mismatch warnings.
	cfg.Persona = PersonaCustom
	if err := Validate(cfg); err != nil {
		t.Fatalf("custom persona should pass validation: %v", err)
	}
	if w := Warnings(cfg); len(w) != 0 {
		t.Errorf("custom persona should have no warnings, got %v", w)
	}
}

func TestLoadOrCreateSecretsGenerateAndReload(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	t.Cleanup(func() { _ = os.Chmod(secretPath, 0o600) })

	cfg := Default()
	cfg.DataDir = dir

	cur1, prev1, gen1, err := LoadOrCreateSecrets(cfg)
	if err != nil {
		t.Fatalf("first LoadOrCreateSecrets error: %v", err)
	}
	if !gen1 {
		t.Errorf("expected generated=true on first call")
	}
	if len(cur1) != 32 {
		t.Errorf("len(current) = %d, want 32", len(cur1))
	}
	if prev1 != nil {
		t.Errorf("expected nil previous secret")
	}

	raw, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("expected generated secret file at %s: %v", secretPath, err)
	}
	if len(strings.TrimSpace(string(raw))) != 64 {
		t.Errorf("expected 64 hex chars in secret file, got %d", len(strings.TrimSpace(string(raw))))
	}

	// Second call reloads the same secret with generated=false.
	cur2, prev2, gen2, err := LoadOrCreateSecrets(cfg)
	if err != nil {
		t.Fatalf("second LoadOrCreateSecrets error: %v", err)
	}
	if gen2 {
		t.Errorf("expected generated=false on reload")
	}
	if !bytes.Equal(cur1, cur2) {
		t.Errorf("reloaded secret differs from generated secret")
	}
	if prev2 != nil {
		t.Errorf("expected nil previous secret on reload")
	}
}

func TestLoadOrCreateSecretsFromFiles(t *testing.T) {
	dir := t.TempDir()
	curBytes := bytes.Repeat([]byte{0xab}, 32)
	prevBytes := bytes.Repeat([]byte{0xcd}, 32)
	curPath := filepath.Join(dir, "cur")
	prevPath := filepath.Join(dir, "prev")
	if err := os.WriteFile(curPath, []byte(hex.EncodeToString(curBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevPath, []byte(hex.EncodeToString(prevBytes)), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := Default()
	cfg.DataDir = dir
	cfg.Secrets.ServerSecretFile = curPath
	cfg.Secrets.PreviousSecretFile = prevPath

	cur, prev, gen, err := LoadOrCreateSecrets(cfg)
	if err != nil {
		t.Fatalf("LoadOrCreateSecrets error: %v", err)
	}
	if gen {
		t.Errorf("expected generated=false when reading existing files")
	}
	if !bytes.Equal(cur, curBytes) {
		t.Errorf("current secret mismatch")
	}
	if !bytes.Equal(prev, prevBytes) {
		t.Errorf("previous secret mismatch")
	}
}

func TestLoadOrCreateSecretsMissingConfiguredFallsBack(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "secret"), 0o600) })

	cfg := Default()
	cfg.DataDir = dir
	cfg.Secrets.ServerSecretFile = filepath.Join(dir, "does-not-exist")

	cur, _, gen, err := LoadOrCreateSecrets(cfg)
	if err != nil {
		t.Fatalf("expected fallback generation, got error: %v", err)
	}
	if !gen || len(cur) != 32 {
		t.Errorf("got gen=%v len=%d, want gen=true len=32", gen, len(cur))
	}
}
