package honeycreds

import (
	"container/list"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	// DefaultTTL is the default honey credential lifetime (aligned with 30-day retention).
	DefaultTTL   = 30 * 24 * time.Hour
	maxCacheSize = 4096
)

var (
	serviceWords = []string{
		"deploy", "backup", "vault", "ci", "ops", "sync",
		"runner", "api", "db", "worker", "ingest", "cache",
		"metrics", "audit", "stage", "build", "batch", "proxy",
		"admin", "agent", "mirror", "export", "secret", "token",
	}
	upperChars   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	lowerChars   = "abcdefghijkmnopqrstuvwxyz"
	digitChars   = "0123456789"
	specialChars = "#!@$%*-_"
)

// Cred represents a cross-protocol honey credential.
type Cred struct {
	ID                  string        `json:"id"`
	Username            string        `json:"username"`
	Password            string        `json:"password"`
	CampaignID          string        `json:"campaign_id"`
	IssuedToFingerprint string        `json:"issued_to_fingerprint"`
	IssuedIPHash        string        `json:"issued_ip_hash"`
	SourceProto         string        `json:"source_proto"`
	IssuedAt            time.Time     `json:"issued_at"`
	TTL                 time.Duration `json:"ttl"`
}

type cacheEntry struct {
	password string
	cred     Cred
}

// Manager issues, verifies, and correlates cross-protocol honey credentials.
type Manager struct {
	seeder *core.Seeder
	sink   telemetry.Sink
	store  *telemetry.Store

	mu      sync.Mutex
	byPass  map[string]*list.Element
	lruList *list.List
}

// New creates a honey-creds Manager with an in-memory thread-safe LRU cache.
func New(seeder *core.Seeder, sink telemetry.Sink, store *telemetry.Store) *Manager {
	return &Manager{
		seeder:  seeder,
		sink:    sink,
		store:   store,
		byPass:  make(map[string]*list.Element),
		lruList: list.New(),
	}
}

// CampaignID returns the first 16 hex characters of HMAC("campaign", seed).
func CampaignID(seeder *core.Seeder, seed string) string {
	if seeder == nil {
		return ""
	}
	mac := seeder.MAC("campaign", seed)
	return hex.EncodeToString(mac[:8])
}

// Issue deterministically generates a honey credential scoped to campaignSeed and sourceProto,
// persists it to the store (if non-nil), caches it, and emits a cred_issued event.
func (m *Manager) Issue(campaignSeed, ipHash, sourceProto string) Cred {
	now := time.Now().UTC()
	campID := CampaignID(m.seeder, campaignSeed)

	var (
		username string
		password string
		credID   string
	)
	if m.seeder != nil {
		userMAC := m.seeder.MAC("creduser", campaignSeed, sourceProto)
		username = deriveUsername(userMAC)
		pwMAC := m.seeder.MAC("credpw", username)
		password = derivePassword(pwMAC)
		idMAC := m.seeder.MAC("credid", campaignSeed, sourceProto, username)
		credID = hex.EncodeToString(idMAC[:8])
	}

	c := Cred{
		ID:                  credID,
		Username:            username,
		Password:            password,
		CampaignID:          campID,
		IssuedToFingerprint: campaignSeed,
		IssuedIPHash:        ipHash,
		SourceProto:         sourceProto,
		IssuedAt:            now,
		TTL:                 DefaultTTL,
	}

	m.cachePut(c)

	if m.store != nil {
		_ = m.store.SaveCred(toCredRecord(c))
	}
	if m.sink != nil {
		m.sink.Emit(telemetry.Event{
			TS:         now,
			Type:       "cred_issued",
			CampaignID: c.CampaignID,
			SrcIPHash:  ipHash,
			Protocol:   sourceProto,
			Fields: map[string]any{
				"cred_id":      c.ID,
				"username":     c.Username,
				"source_proto": sourceProto,
				"ttl_seconds":  int64(c.TTL.Seconds()),
			},
		})
	}
	return c
}

// Verify performs stateless HMAC verification of (user, pass) against both current
// and previous secrets in constant time. If matched and present in cache/store, the
// full persisted Cred record is returned; otherwise a minimal Cred with Username and Password.
func (m *Manager) Verify(user, pass string) (Cred, bool) {
	if m.seeder == nil || user == "" || pass == "" {
		return Cred{}, false
	}

	curPW := derivePassword(m.seeder.MAC("credpw", user))
	match := subtle.ConstantTimeCompare([]byte(pass), []byte(curPW)) == 1
	if !match && m.seeder.HasPrevious() {
		prevMAC := m.seeder.MACPrevious("credpw", user)
		if len(prevMAC) > 0 {
			prevPW := derivePassword(prevMAC)
			match = subtle.ConstantTimeCompare([]byte(pass), []byte(prevPW)) == 1
		}
	}
	if !match {
		return Cred{}, false
	}

	if c, ok := m.LookupByPassword(pass); ok && c.Username == user {
		return c, true
	}
	return Cred{
		Username: user,
		Password: pass,
	}, true
}

// LookupByPassword searches the in-memory LRU cache and falls back to the persistent store.
func (m *Manager) LookupByPassword(pw string) (Cred, bool) {
	if pw == "" {
		return Cred{}, false
	}
	if c, ok := m.cacheGet(pw); ok {
		return c, true
	}
	if m.store != nil {
		rec, ok, err := m.store.LookupCredByPassword(pw)
		if err == nil && ok {
			c := fromCredRecord(rec)
			m.cachePut(c)
			return c, true
		}
	}
	return Cred{}, false
}

// Redeem records a cross-protocol honey credential redemption, detects IP hopping,
// emits a cred_redeemed telemetry event, increments Prometheus counters, and links the campaign.
func (m *Manager) Redeem(c Cred, targetProto, ipHash, sessionID string) {
	now := time.Now().UTC()
	ipHop := ipHash != c.IssuedIPHash && c.IssuedIPHash != ""

	if m.sink != nil {
		m.sink.Emit(telemetry.Event{
			TS:         now,
			Type:       "cred_redeemed",
			CampaignID: c.CampaignID,
			SessionID:  sessionID,
			SrcIPHash:  ipHash,
			Protocol:   targetProto,
			Fields: map[string]any{
				"ip_hop":       ipHop,
				"source_proto": c.SourceProto,
				"target_proto": targetProto,
				"cred_id":      c.ID,
				"username":     c.Username,
			},
		})
	}

	telemetry.IncHoneyCredRedeemed(c.SourceProto, targetProto)
	telemetry.IncCrossProtoHop(c.SourceProto, targetProto, "honey_cred")

	if m.store != nil && c.CampaignID != "" {
		_ = m.store.LinkCampaign(c.CampaignID, targetProto, "", now)
	}
}

func (m *Manager) cachePut(c Cred) {
	if c.Password == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if elem, ok := m.byPass[c.Password]; ok {
		elem.Value = cacheEntry{password: c.Password, cred: c}
		m.lruList.MoveToFront(elem)
		return
	}
	elem := m.lruList.PushFront(cacheEntry{password: c.Password, cred: c})
	m.byPass[c.Password] = elem
	for m.lruList.Len() > maxCacheSize {
		oldest := m.lruList.Back()
		if oldest == nil {
			break
		}
		m.lruList.Remove(oldest)
		entry := oldest.Value.(cacheEntry)
		delete(m.byPass, entry.password)
	}
}

func (m *Manager) cacheGet(pw string) (Cred, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	elem, ok := m.byPass[pw]
	if !ok {
		return Cred{}, false
	}
	entry := elem.Value.(cacheEntry)
	if entry.cred.TTL > 0 && !entry.cred.IssuedAt.IsZero() && time.Now().UTC().After(entry.cred.IssuedAt.Add(entry.cred.TTL)) {
		m.lruList.Remove(elem)
		delete(m.byPass, pw)
		return Cred{}, false
	}
	m.lruList.MoveToFront(elem)
	return entry.cred, true
}

func deriveUsername(mac []byte) string {
	word := serviceWords[int(mac[0])%len(serviceWords)]
	return "svc_" + word + "_" + hex.EncodeToString(mac[1:3])
}

// derivePassword produces a realistic 11-char password like "Vlt#92cA!mQ"
// containing uppercase, lowercase, digits, and special characters.
func derivePassword(mac []byte) string {
	out := make([]byte, 11)
	out[0] = upperChars[int(mac[0])%len(upperChars)]
	out[1] = lowerChars[int(mac[1])%len(lowerChars)]
	out[2] = lowerChars[int(mac[2])%len(lowerChars)]
	out[3] = specialChars[int(mac[3])%len(specialChars)]
	out[4] = digitChars[int(mac[4])%len(digitChars)]
	out[5] = digitChars[int(mac[5])%len(digitChars)]
	out[6] = lowerChars[int(mac[6])%len(lowerChars)]
	out[7] = upperChars[int(mac[7])%len(upperChars)]
	out[8] = specialChars[int(mac[8])%len(specialChars)]
	out[9] = lowerChars[int(mac[9])%len(lowerChars)]
	out[10] = upperChars[int(mac[10])%len(upperChars)]
	return string(out)
}

func toCredRecord(c Cred) telemetry.CredRecord {
	return telemetry.CredRecord{
		CredID:              c.ID,
		Username:            c.Username,
		Password:            c.Password,
		CampaignID:          c.CampaignID,
		IssuedToFingerprint: c.IssuedToFingerprint,
		IssuedIPHash:        c.IssuedIPHash,
		SourceProto:         c.SourceProto,
		IssuedAt:            c.IssuedAt,
		TTL:                 c.TTL,
	}
}

func fromCredRecord(r telemetry.CredRecord) Cred {
	return Cred{
		ID:                  r.CredID,
		Username:            r.Username,
		Password:            r.Password,
		CampaignID:          r.CampaignID,
		IssuedToFingerprint: r.IssuedToFingerprint,
		IssuedIPHash:        r.IssuedIPHash,
		SourceProto:         r.SourceProto,
		IssuedAt:            r.IssuedAt,
		TTL:                 r.TTL,
	}
}
