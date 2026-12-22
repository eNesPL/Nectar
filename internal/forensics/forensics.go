package forensics

import (
	"io"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
)

// Intent describes a detected attacker action mapped to MITRE ATT&CK.
type Intent struct {
	Name      string `json:"name"`
	Category  string `json:"category"`
	MITRE     string `json:"mitre"`
	Evidence  string `json:"evidence,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// IOCs holds extracted indicators of compromise from commands or payloads.
type IOCs struct {
	URLs           []string `json:"urls,omitempty"`
	Domains        []string `json:"domains,omitempty"`
	IPs            []string `json:"ips,omitempty"`
	Packages       []string `json:"packages,omitempty"`
	SSHKeys        []string `json:"ssh_keys,omitempty"`
	CronEntries    []string `json:"cron_entries,omitempty"`
	DecodedBase64  []string `json:"decoded_base64,omitempty"`
	Wallets        []string `json:"wallets,omitempty"`
}

// CommandRecord logs a single interactive command in a session.
type CommandRecord struct {
	TS          time.Time        `json:"ts"`
	Command     string           `json:"command"`
	Output      string           `json:"output,omitempty"`
	ThinkTimeMs int64            `json:"think_time_ms"`
	Tokens      core.TokenCounts `json:"tokens"`
	Intents     []Intent         `json:"intents,omitempty"`
}

// SessionInput is passed to BuildReport to generate a forensic dossier.
type SessionInput struct {
	SessionID   string
	CampaignID  string
	Protocol    string
	SrcIPHash   string
	ASN         string
	Username    string
	Password    string
	AuthType    string
	ActorClass  string
	StartedAt   time.Time
	EndedAt     time.Time
	Commands    []CommandRecord
	TotalTokens core.TokenCounts
	EstUSD      float64
}

// Report is a structured forensic session dossier.
type Report struct {
	SessionID        string          `json:"session_id"`
	CampaignID       string          `json:"campaign_id"`
	Protocol         string          `json:"protocol"`
	ActorClass       string          `json:"actor_class"`
	ExecutiveSummary string          `json:"executive_summary"`
	Intents          []Intent        `json:"intents"`
	MITRETags        []string        `json:"mitre_tags"`
	IOCs             IOCs            `json:"iocs"`
	TotalTokens      core.TokenCounts `json:"total_tokens"`
	EstUSD           float64         `json:"est_usd"`
	Commands         []CommandRecord `json:"commands"`
}

func (r Report) Markdown() string { panic("TODO") }

func Analyze(cmd string) ([]Intent, IOCs)                  { panic("TODO") }
func Category(intents []Intent) string                     { panic("TODO") }
func ClassifyQuery(engine, query string) (string, []Intent) { panic("TODO") }
func BuildReport(in SessionInput) Report                   { panic("TODO") }

// CastRecorder writes asciicast v2 session recordings.
type CastRecorder struct{}

func NewCastRecorder(w io.Writer, width, height int, title string, maxBytes int) *CastRecorder {
	panic("TODO")
}
func (c *CastRecorder) Output(data string) error { panic("TODO") }
func (c *CastRecorder) Input(data string) error  { panic("TODO") }
func (c *CastRecorder) Close() error             { panic("TODO") }
