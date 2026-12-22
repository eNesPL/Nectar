package telemetry

import (
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
)

// SchemaVersion is the telemetry event schema version.
const SchemaVersion = 1

// Event represents a high-cardinality cold-path telemetry record.
type Event struct {
	TS               time.Time        `json:"ts"`
	SchemaVersion    int              `json:"schema_version"`
	Type             string           `json:"type"` // request,auth,command,session_end,prompt,upload,canary,cred_issued,cred_redeemed,db_query,intent,vuln_probe
	CampaignID       string           `json:"campaign_id,omitempty"`
	SessionID        string           `json:"session_id,omitempty"`
	SrcIPHash        string           `json:"src_ip_hash,omitempty"`
	SrcIP            string           `json:"-"`
	ASN              string           `json:"asn,omitempty"`
	Protocol         string           `json:"protocol,omitempty"`
	Module           string           `json:"module,omitempty"`
	Persona          string           `json:"persona,omitempty"`
	Canary           string           `json:"canary,omitempty"`
	Template         string           `json:"template,omitempty"`
	Depth            int              `json:"depth,omitempty"`
	ThinkTimeMs      int64            `json:"think_time_ms,omitempty"`
	BytesSent        int64            `json:"bytes_sent,omitempty"`
	StreamCompletion float64          `json:"stream_completion,omitempty"`
	Tokens           core.TokenCounts `json:"tokens"`
	Estimated        bool             `json:"estimated"`
	ActorClass       string           `json:"actor_class,omitempty"`
	Fields           map[string]any   `json:"fields,omitempty"`
}

// Sink receives telemetry events without ever blocking the network hot path.
type Sink interface {
	Emit(Event)
}

// ShellSession represents a recorded interactive session (SSH/Telnet/ADB).
type ShellSession struct {
	SessionID    string    `json:"session_id"`
	CampaignID   string    `json:"campaign_id"`
	Protocol     string    `json:"protocol"`
	Username     string    `json:"username"`
	Password     string    `json:"password"`
	AuthType     string    `json:"auth_type"`
	HoneyCredID  string    `json:"honey_cred_id,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	EndedAt      time.Time `json:"ended_at"`
	IntentsJSON  []byte    `json:"intents_json,omitempty"`
	MitreJSON    []byte    `json:"mitre_json,omitempty"`
	IOCsJSON     []byte    `json:"iocs_json,omitempty"`
	CommandsJSON []byte    `json:"commands_json,omitempty"`
	SummaryText  string    `json:"summary_text,omitempty"`
	Cast         []byte    `json:"-"`
}
