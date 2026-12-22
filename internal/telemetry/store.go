package telemetry

import (
	"context"
	"time"
)

// CredRecord represents a persisted honey-cred entry for cross-protocol correlation.
type CredRecord struct {
	CredID              string
	Username            string
	Password            string
	CampaignID          string
	IssuedToFingerprint string
	IssuedIPHash        string
	SourceProto         string
	IssuedAt            time.Time
	TTL                 time.Duration
}

// Campaign represents an aggregated multi-protocol attacker campaign.
type Campaign struct {
	CampaignID       string    `json:"campaign_id"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	ActorClass       string    `json:"actor_class"`
	ProtocolsTouched []string  `json:"protocols_touched"`
	KillChainDepth   int       `json:"kill_chain_depth"`
	TotalTokensO200k int64     `json:"total_tokens_o200k"`
	TotalTokensClaud int64     `json:"total_tokens_claude"`
	TotalTokensSP    int64     `json:"total_tokens_sp"`
	EstUSDBurned     float64   `json:"est_usd_burned"`
	EventCount       int64     `json:"event_count"`
}

// Report aggregates telemetry over a time window.
type Report struct {
	Since              time.Time         `json:"since"`
	Until              time.Time         `json:"until"`
	TotalEvents        int64             `json:"total_events"`
	TotalCampaigns     int64             `json:"total_campaigns"`
	CrossProtoCampaign int64             `json:"cross_proto_campaigns"`
	TotalSessions      int64             `json:"total_sessions"`
	TotalPrompts       int64             `json:"total_prompts"`
	TotalUploads       int64             `json:"total_uploads"`
	CredsIssued        int64             `json:"creds_issued"`
	CredsRedeemed      int64             `json:"creds_redeemed"`
	TokensO200k        int64             `json:"tokens_o200k"`
	TokensClaude       int64             `json:"tokens_claude"`
	TokensSP           int64             `json:"tokens_sp"`
	EstUSDBurned       float64           `json:"est_usd_burned"`
	ByProtocol         map[string]int64  `json:"by_protocol"`
	ByActorClass       map[string]int64  `json:"by_actor_class"`
	TopCampaigns       []Campaign        `json:"top_campaigns"`
	RecentSessions     []ShellSession    `json:"recent_sessions"`
}

// RetentionConfig controls SQLite retention and disk bounds.
type RetentionConfig struct {
	RetentionDays      int
	MaxDBSizeMB        int
	IPLogRetentionDays int
}

// Store is the SQLite WAL cold-path store.
type Store struct{}

func OpenStore(path string) (*Store, error) { panic("TODO") }
func (s *Store) Close() error              { panic("TODO") }
func (s *Store) WriteBatch(events []Event) error {
	panic("TODO")
}
func (s *Store) SaveShellSession(sess ShellSession) error { panic("TODO") }
func (s *Store) SaveCred(rec CredRecord) error            { panic("TODO") }
func (s *Store) LookupCred(id string) (CredRecord, bool, error) {
	panic("TODO")
}
func (s *Store) LookupCredByPassword(pw string) (CredRecord, bool, error) {
	panic("TODO")
}
func (s *Store) LinkCampaign(campaignID, protocol, actorClass string, now time.Time) error {
	panic("TODO")
}
func (s *Store) ListCampaigns(limit int) ([]Campaign, error)         { panic("TODO") }
func (s *Store) GetSession(sessionID string) (ShellSession, bool, error) {
	panic("TODO")
}
func (s *Store) ListSessions(limit int) ([]ShellSession, error) { panic("TODO") }
func (s *Store) Report(since time.Time) (Report, error)         { panic("TODO") }
func (s *Store) RunRetention(ctx context.Context, cfg RetentionConfig) {
	panic("TODO")
}
func (s *Store) Backup(path string) error { panic("TODO") }
func (s *Store) DBSizeBytes() int64       { panic("TODO") }
