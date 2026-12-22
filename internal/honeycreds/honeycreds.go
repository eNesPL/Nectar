package honeycreds

import (
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

// Cred represents a cross-protocol honey credential.
type Cred struct {
	ID                  string    `json:"id"`
	Username            string    `json:"username"`
	Password            string    `json:"password"`
	CampaignID          string    `json:"campaign_id"`
	IssuedToFingerprint string    `json:"issued_to_fingerprint"`
	IssuedIPHash        string    `json:"issued_ip_hash"`
	SourceProto         string    `json:"source_proto"`
	IssuedAt            time.Time `json:"issued_at"`
	TTL                 time.Duration `json:"ttl"`
}

// Manager issues, verifies, and correlates cross-protocol honey credentials.
type Manager struct{}

func New(seeder *core.Seeder, sink telemetry.Sink, store *telemetry.Store) *Manager { panic("TODO") }
func CampaignID(seeder *core.Seeder, seed string) string                             { panic("TODO") }
func (m *Manager) Issue(campaignSeed, ipHash, sourceProto string) Cred               { panic("TODO") }
func (m *Manager) Verify(user, pass string) (Cred, bool)                             { panic("TODO") }
func (m *Manager) LookupByPassword(pw string) (Cred, bool)                           { panic("TODO") }
func (m *Manager) Redeem(c Cred, targetProto, ipHash, sessionID string)              { panic("TODO") }
