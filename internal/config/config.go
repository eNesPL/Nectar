package config

import "time"

// Duration wraps time.Duration for YAML marshaling/unmarshaling.
type Duration struct {
	time.Duration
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

func Default() *Config            { panic("TODO") }
func Load(path string) (*Config, error) { panic("TODO") }
