package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nectar-honeypot/nectar/personas"
)

const (
	AuthModeAcceptRootAny      = "accept_root_any"
	AuthModeHoneyCredsPriority = "honey_creds_priority"
	PersonaCustom              = "custom"
	secretSizeBytes            = 32
)

// Duration wraps time.Duration for YAML marshaling/unmarshaling.
type Duration struct {
	time.Duration
}

func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// Config is the top-level Nectar configuration matching DESIGN.md section 12.2.
type Config struct {
	Persona   string                  `yaml:"persona"`
	DataDir   string                  `yaml:"data_dir"`
	Secrets   SecretsConfig           `yaml:"secrets"`
	Limits    LimitsConfig            `yaml:"limits"`
	Modules   map[string]ModuleConfig `yaml:"modules"`
	Telemetry TelemetryConfig         `yaml:"telemetry"`
	Privacy   PrivacyConfig           `yaml:"privacy"`
	Retention RetentionConfig         `yaml:"retention"`
	Egress    EgressConfig            `yaml:"egress"`
	UI        UIConfig                `yaml:"ui"`
}

type SecretsConfig struct {
	ServerSecretFile   string `yaml:"server_secret_file"`
	PreviousSecretFile string `yaml:"previous_secret_file"`
}

type LimitsConfig struct {
	MaxConnPerIP          int                `yaml:"max_conn_per_ip"`
	MaxConnPerSubnet24    int                `yaml:"max_conn_per_subnet24"`
	GlobalMaxConn         int                `yaml:"global_max_conn"`
	MaxLongStreams        int                `yaml:"max_long_streams"`
	MaxConnectionDuration ConnDurationConfig `yaml:"max_connection_duration"`
}

type ConnDurationConfig struct {
	HTTP   time.Duration `yaml:"http"`
	Stream time.Duration `yaml:"stream"`
	SSH    time.Duration `yaml:"ssh"`
}

type ModuleConfig struct {
	Enabled                  bool   `yaml:"enabled"`
	Port                     int    `yaml:"port,omitempty"`
	Ports                    []int  `yaml:"ports,omitempty"`
	TLSPorts                 []int  `yaml:"tls_ports,omitempty"`
	Bind                     string `yaml:"bind,omitempty"`
	AuthMode                 string `yaml:"auth_mode,omitempty"`
	FakeFailuresBeforeAccept int    `yaml:"fake_failures_before_accept,omitempty"`
	SEOWhitelist             bool   `yaml:"seo_whitelist,omitempty"`
}

type TelemetryConfig struct {
	RingSize        int    `yaml:"ring_size"`
	VictoriaLogsURL string `yaml:"victoria_logs_url"`
}

type PrivacyConfig struct {
	MaskPasswords      bool `yaml:"mask_passwords"`
	IPLogRetentionDays int  `yaml:"ip_log_retention_days"`
}

type RetentionConfig struct {
	RetentionDays   int `yaml:"retention_days"`
	MaxDBSizeMB     int `yaml:"max_db_size_mb"`
	MaxQuarantineMB int `yaml:"max_quarantine_mb"`
}

type EgressConfig struct {
	Enabled        bool     `yaml:"enabled"`
	WebhookURLFile string   `yaml:"webhook_url_file"`
	AllowedHosts   []string `yaml:"allowed_hosts"`
}

type UIConfig struct {
	Bind          string `yaml:"bind"`
	AuthTokenFile string `yaml:"auth_token_file"`
}

// Default returns the default development-safe Nectar configuration.
func Default() *Config {
	return &Config{
		Persona: "ai-cloud-node",
		DataDir: "/data",
		Secrets: SecretsConfig{
			ServerSecretFile:   "",
			PreviousSecretFile: "",
		},
		Limits: LimitsConfig{
			MaxConnPerIP:       10,
			MaxConnPerSubnet24: 50,
			GlobalMaxConn:      3000,
			MaxLongStreams:     300,
			MaxConnectionDuration: ConnDurationConfig{
				HTTP:   30 * time.Second,
				Stream: 5 * time.Minute,
				SSH:    10 * time.Minute,
			},
		},
		Modules: map[string]ModuleConfig{
			"http": {
				Enabled:      true,
				Ports:        []int{8080},
				TLSPorts:     []int{8443},
				SEOWhitelist: true,
			},
			"mcp": {
				Enabled: true,
				Port:    8081,
			},
			"ollama": {
				Enabled: true,
				Port:    11434,
			},
			"openai": {
				Enabled: true,
				Port:    8000,
			},
			"ssh": {
				Enabled:                  true,
				Port:                     2222,
				AuthMode:                 AuthModeAcceptRootAny,
				FakeFailuresBeforeAccept: 1,
			},
			"redis": {
				Enabled: true,
				Port:    6379,
			},
			"postgres": {
				Enabled: false,
				Port:    5432,
			},
			"tcp_sink": {
				Enabled: false,
			},
		},
		Telemetry: TelemetryConfig{
			RingSize: 8192,
		},
		Privacy: PrivacyConfig{
			MaskPasswords:      false,
			IPLogRetentionDays: 7,
		},
		Retention: RetentionConfig{
			RetentionDays:   30,
			MaxDBSizeMB:     500,
			MaxQuarantineMB: 256,
		},
		Egress: EgressConfig{
			Enabled: false,
		},
		UI: UIConfig{
			Bind: "127.0.0.1:9090",
		},
	}
}

// Load reads a YAML config file, merges it onto Default(), and validates the result.
// If path is empty, Default() is validated and returned.
func Load(path string) (*Config, error) {
	cfg := Default()
	if strings.TrimSpace(path) == "" {
		if err := Validate(cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := mergeYAML(cfg, data); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := Validate(cfg); err != nil {
		return nil, fmt.Errorf("validate config %q: %w", path, err)
	}
	return cfg, nil
}

// mergeYAML decodes YAML onto cfg while merging each entry in modules field-by-field
// onto its existing default instead of replacing the entire ModuleConfig struct.
func mergeYAML(cfg *Config, data []byte) error {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	if root.Kind == 0 || len(root.Content) == 0 {
		return nil
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return fmt.Errorf("config root must be a YAML mapping")
	}

	// Build a copy of the document without "modules" so decoding into cfg keeps default module fields intact.
	filtered := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	var modulesNode *yaml.Node
	for i := 0; i+1 < len(doc.Content); i += 2 {
		k, v := doc.Content[i], doc.Content[i+1]
		if k.Value == "modules" {
			modulesNode = v
			continue
		}
		filtered.Content = append(filtered.Content, k, v)
	}
	if len(filtered.Content) > 0 {
		if err := filtered.Decode(cfg); err != nil {
			return err
		}
	}
	if modulesNode != nil {
		if modulesNode.Kind != yaml.MappingNode {
			return fmt.Errorf("modules must be a YAML mapping")
		}
		if cfg.Modules == nil {
			cfg.Modules = make(map[string]ModuleConfig)
		}
		for i := 0; i+1 < len(modulesNode.Content); i += 2 {
			name := modulesNode.Content[i].Value
			val := modulesNode.Content[i+1]
			mc := cfg.Modules[name]
			if err := val.Decode(&mc); err != nil {
				return fmt.Errorf("module %q: %w", name, err)
			}
			cfg.Modules[name] = mc
		}
	}
	return nil
}

// Validate checks configuration invariants and bounds.
func Validate(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}
	if strings.TrimSpace(cfg.Persona) == "" {
		return fmt.Errorf("persona is required")
	}
	if cfg.Persona != PersonaCustom {
		if _, err := personas.Load(cfg.Persona); err != nil {
			return fmt.Errorf("invalid persona %q: %w", cfg.Persona, err)
		}
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return fmt.Errorf("data_dir is required")
	}
	if cfg.Limits.MaxConnPerIP <= 0 {
		return fmt.Errorf("limits.max_conn_per_ip must be positive, got %d", cfg.Limits.MaxConnPerIP)
	}
	if cfg.Limits.MaxConnPerSubnet24 <= 0 {
		return fmt.Errorf("limits.max_conn_per_subnet24 must be positive, got %d", cfg.Limits.MaxConnPerSubnet24)
	}
	if cfg.Limits.GlobalMaxConn <= 0 {
		return fmt.Errorf("limits.global_max_conn must be positive, got %d", cfg.Limits.GlobalMaxConn)
	}
	if cfg.Limits.MaxLongStreams <= 0 {
		return fmt.Errorf("limits.max_long_streams must be positive, got %d", cfg.Limits.MaxLongStreams)
	}
	if cfg.Limits.MaxConnectionDuration.HTTP <= 0 {
		return fmt.Errorf("limits.max_connection_duration.http must be positive")
	}
	if cfg.Limits.MaxConnectionDuration.Stream <= 0 {
		return fmt.Errorf("limits.max_connection_duration.stream must be positive")
	}
	if cfg.Limits.MaxConnectionDuration.SSH <= 0 {
		return fmt.Errorf("limits.max_connection_duration.ssh must be positive")
	}
	if cfg.Telemetry.RingSize <= 0 {
		return fmt.Errorf("telemetry.ring_size must be positive, got %d", cfg.Telemetry.RingSize)
	}
	if cfg.Privacy.IPLogRetentionDays <= 0 {
		return fmt.Errorf("privacy.ip_log_retention_days must be positive, got %d", cfg.Privacy.IPLogRetentionDays)
	}
	if cfg.Retention.RetentionDays <= 0 {
		return fmt.Errorf("retention.retention_days must be positive, got %d", cfg.Retention.RetentionDays)
	}
	if cfg.Retention.MaxDBSizeMB <= 0 {
		return fmt.Errorf("retention.max_db_size_mb must be positive, got %d", cfg.Retention.MaxDBSizeMB)
	}
	if cfg.Retention.MaxQuarantineMB <= 0 {
		return fmt.Errorf("retention.max_quarantine_mb must be positive, got %d", cfg.Retention.MaxQuarantineMB)
	}
	if cfg.UI.Bind != "" {
		if _, portStr, err := net.SplitHostPort(cfg.UI.Bind); err != nil {
			return fmt.Errorf("ui.bind %q is invalid: %w", cfg.UI.Bind, err)
		} else {
			p, err := strconv.Atoi(portStr)
			if err != nil || !validPort(p) {
				return fmt.Errorf("ui.bind %q has invalid port %q", cfg.UI.Bind, portStr)
			}
		}
	}

	modNames := make([]string, 0, len(cfg.Modules))
	for name := range cfg.Modules {
		modNames = append(modNames, name)
	}
	sort.Strings(modNames)

	for _, name := range modNames {
		mc := cfg.Modules[name]
		if mc.Port != 0 && !validPort(mc.Port) {
			return fmt.Errorf("modules.%s.port %d out of range 1..65535", name, mc.Port)
		}
		for _, p := range mc.Ports {
			if !validPort(p) {
				return fmt.Errorf("modules.%s.ports entry %d out of range 1..65535", name, p)
			}
		}
		for _, p := range mc.TLSPorts {
			if !validPort(p) {
				return fmt.Errorf("modules.%s.tls_ports entry %d out of range 1..65535", name, p)
			}
		}
		if mc.FakeFailuresBeforeAccept < 0 {
			return fmt.Errorf("modules.%s.fake_failures_before_accept must be >= 0, got %d", name, mc.FakeFailuresBeforeAccept)
		}
		if name == "ssh" && mc.AuthMode != "" &&
			mc.AuthMode != AuthModeAcceptRootAny && mc.AuthMode != AuthModeHoneyCredsPriority {
			return fmt.Errorf("modules.ssh.auth_mode %q must be %q or %q", mc.AuthMode, AuthModeAcceptRootAny, AuthModeHoneyCredsPriority)
		}
		if mc.Enabled && name != "ui" && name != "tcp_sink" &&
			mc.Port == 0 && len(mc.Ports) == 0 && len(mc.TLSPorts) == 0 {
			return fmt.Errorf("modules.%s is enabled but has no port configured", name)
		}
	}
	return nil
}

func validPort(p int) bool {
	return p >= 1 && p <= 65535
}

// Warnings reports non-fatal configuration issues, such as enabled modules outside
// the active persona's allowed_modules list (when persona != "custom").
func Warnings(cfg *Config) []string {
	if cfg == nil || cfg.Persona == PersonaCustom || cfg.Persona == "" {
		return nil
	}
	p, err := personas.Load(cfg.Persona)
	if err != nil {
		return []string{fmt.Sprintf("cannot load persona %q to verify module coherence: %v", cfg.Persona, err)}
	}
	modNames := make([]string, 0, len(cfg.Modules))
	for name := range cfg.Modules {
		modNames = append(modNames, name)
	}
	sort.Strings(modNames)

	var warnings []string
	for _, name := range modNames {
		mc := cfg.Modules[name]
		if !mc.Enabled {
			continue
		}
		if !p.AllowsModule(name) {
			warnings = append(warnings, fmt.Sprintf("module %q is enabled but not in persona %q allowed_modules", name, p.Name))
		}
	}
	return warnings
}

// LoadOrCreateSecrets reads server_secret_file (and optional previous_secret_file).
// When server_secret_file is empty or does not exist, it loads or creates <data_dir>/secret
// containing 32 random bytes encoded as 64 hex chars with mode 0400.
// generated is true only when a new secret file was created on this call.
func LoadOrCreateSecrets(cfg *Config) (current, previous []byte, generated bool, err error) {
	if cfg == nil {
		return nil, nil, false, fmt.Errorf("config is nil")
	}

	if path := strings.TrimSpace(cfg.Secrets.ServerSecretFile); path != "" {
		sec, readErr := readSecretFile(path)
		if readErr == nil {
			current = sec
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return nil, nil, false, fmt.Errorf("read server_secret_file %q: %w", path, readErr)
		}
	}

	if current == nil {
		if strings.TrimSpace(cfg.DataDir) == "" {
			return nil, nil, false, fmt.Errorf("data_dir is required to store generated secret")
		}
		fallback := filepath.Join(cfg.DataDir, "secret")
		sec, readErr := readSecretFile(fallback)
		if readErr == nil {
			current = sec
		} else if errors.Is(readErr, os.ErrNotExist) {
			raw := make([]byte, secretSizeBytes)
			if _, randErr := rand.Read(raw); randErr != nil {
				return nil, nil, false, fmt.Errorf("generate server secret: %w", randErr)
			}
			if mkErr := os.MkdirAll(cfg.DataDir, 0o700); mkErr != nil {
				return nil, nil, false, fmt.Errorf("create data_dir %q: %w", cfg.DataDir, mkErr)
			}
			encoded := []byte(hex.EncodeToString(raw))
			f, openErr := os.OpenFile(fallback, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
			if openErr != nil {
				return nil, nil, false, fmt.Errorf("create secret file %q: %w", fallback, openErr)
			}
			_, writeErr := f.Write(encoded)
			closeErr := f.Close()
			if writeErr != nil {
				return nil, nil, false, fmt.Errorf("write secret file %q: %w", fallback, writeErr)
			}
			if closeErr != nil {
				return nil, nil, false, fmt.Errorf("close secret file %q: %w", fallback, closeErr)
			}
			_ = os.Chmod(fallback, 0o400)
			current = raw
			generated = true
		} else {
			return nil, nil, false, fmt.Errorf("read fallback secret %q: %w", fallback, readErr)
		}
	}

	if prevPath := strings.TrimSpace(cfg.Secrets.PreviousSecretFile); prevPath != "" {
		sec, readErr := readSecretFile(prevPath)
		if readErr != nil {
			return nil, nil, false, fmt.Errorf("read previous_secret_file %q: %w", prevPath, readErr)
		}
		previous = sec
	}

	return current, previous, generated, nil
}

func readSecretFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("secret file %q is empty", path)
	}
	if len(trimmed)%2 == 0 && len(trimmed) >= secretSizeBytes*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil {
			return decoded, nil
		}
	}
	return []byte(trimmed), nil
}
