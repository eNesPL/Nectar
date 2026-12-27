package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	// fixedTSLayout preserves strict chronological ordering under SQLite string comparisons.
	fixedTSLayout = "2006-01-02T15:04:05.000000000Z"

	// defaultUSDPerMillionO200k is a conservative blended USD estimate per 1M o200k tokens.
	defaultUSDPerMillionO200k = 2.50

	defaultListLimit         = 100
	defaultRetentionInterval = time.Hour
	retentionDeleteBatch     = 1000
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


type EventRecord struct {
	ID int64 `json:"id"`
	TS time.Time `json:"ts"`
	Type string `json:"type"`
	CampaignID string `json:"campaign_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	SrcIPHash string `json:"src_ip_hash,omitempty"`
	ASN string `json:"asn,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Module string `json:"module,omitempty"`
	Persona string `json:"persona,omitempty"`
	Canary string `json:"canary,omitempty"`
	Template string `json:"template,omitempty"`
	Depth int `json:"depth,omitempty"`
	ThinkTimeMs int64 `json:"think_time_ms,omitempty"`
	BytesSent int64 `json:"bytes_sent,omitempty"`
	StreamCompletion float64 `json:"stream_completion,omitempty"`
	TokensO200k int64 `json:"tokens_o200k,omitempty"`
	TokensClaude int64 `json:"tokens_claude,omitempty"`
	TokensSP int64 `json:"tokens_sp,omitempty"`
	Estimated bool `json:"estimated"`
	ActorClass string `json:"actor_class,omitempty"`
	Fields map[string]any `json:"fields,omitempty"`
}

// Report aggregates telemetry over a time window.
type Report struct {
	Since              time.Time        `json:"since"`
	Until              time.Time        `json:"until"`
	TotalEvents        int64            `json:"total_events"`
	TotalCampaigns     int64            `json:"total_campaigns"`
	CrossProtoCampaign int64            `json:"cross_proto_campaigns"`
	TotalSessions      int64            `json:"total_sessions"`
	TotalPrompts       int64            `json:"total_prompts"`
	TotalUploads       int64            `json:"total_uploads"`
	CredsIssued        int64            `json:"creds_issued"`
	CredsRedeemed      int64            `json:"creds_redeemed"`
	TokensO200k        int64            `json:"tokens_o200k"`
	TokensClaude       int64            `json:"tokens_claude"`
	TokensSP           int64            `json:"tokens_sp"`
	EstUSDBurned       float64          `json:"est_usd_burned"`
	ByProtocol         map[string]int64 `json:"by_protocol"`
	ByActorClass       map[string]int64 `json:"by_actor_class"`
	TopCampaigns       []Campaign       `json:"top_campaigns"`
	RecentSessions     []ShellSession   `json:"recent_sessions"`
}

// RetentionConfig controls SQLite retention and disk bounds.
type RetentionConfig struct {
	RetentionDays      int
	MaxDBSizeMB        int
	IPLogRetentionDays int
}

// Store is the SQLite WAL cold-path store.
type Store struct {
	db   *sql.DB
	path string
	mu   sync.Mutex
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS campaigns (
	campaign_id TEXT PRIMARY KEY,
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	actor_class TEXT NOT NULL DEFAULT '',
	protocols_touched TEXT NOT NULL DEFAULT '[]',
	kill_chain_depth INTEGER NOT NULL DEFAULT 0,
	total_tokens_o200k INTEGER NOT NULL DEFAULT 0,
	total_tokens_claude INTEGER NOT NULL DEFAULT 0,
	total_tokens_sp INTEGER NOT NULL DEFAULT 0,
	est_usd_burned REAL NOT NULL DEFAULT 0,
	event_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts TEXT NOT NULL,
	schema_version INTEGER NOT NULL,
	type TEXT NOT NULL,
	campaign_id TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	src_ip_hash TEXT NOT NULL DEFAULT '',
	asn TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	module TEXT NOT NULL DEFAULT '',
	persona TEXT NOT NULL DEFAULT '',
	canary TEXT NOT NULL DEFAULT '',
	template TEXT NOT NULL DEFAULT '',
	depth INTEGER NOT NULL DEFAULT 0,
	think_time_ms INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	stream_completion REAL NOT NULL DEFAULT 0,
	tokens_o200k INTEGER NOT NULL DEFAULT 0,
	tokens_claude INTEGER NOT NULL DEFAULT 0,
	tokens_sp INTEGER NOT NULL DEFAULT 0,
	estimated INTEGER NOT NULL DEFAULT 0,
	actor_class TEXT NOT NULL DEFAULT '',
	fields_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_campaign ON events(campaign_id);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);

CREATE TABLE IF NOT EXISTS shell_sessions (
	session_id TEXT PRIMARY KEY,
	campaign_id TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	password TEXT NOT NULL DEFAULT '',
	auth_type TEXT NOT NULL DEFAULT '',
	honey_cred_id TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	ended_at TEXT NOT NULL,
	intents_json BLOB,
	mitre_json BLOB,
	iocs_json BLOB,
	commands_json BLOB,
	summary_text TEXT NOT NULL DEFAULT '',
	cast_blob BLOB
);
CREATE INDEX IF NOT EXISTS idx_shell_sessions_started ON shell_sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_shell_sessions_campaign ON shell_sessions(campaign_id);

CREATE TABLE IF NOT EXISTS honey_creds (
	cred_id TEXT PRIMARY KEY,
	username TEXT NOT NULL,
	password TEXT NOT NULL,
	campaign_id TEXT NOT NULL DEFAULT '',
	issued_to_fingerprint TEXT NOT NULL DEFAULT '',
	issued_ip_hash TEXT NOT NULL DEFAULT '',
	source_proto TEXT NOT NULL DEFAULT '',
	issued_at TEXT NOT NULL,
	ttl_seconds INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_honey_creds_password ON honey_creds(password);
CREATE INDEX IF NOT EXISTS idx_honey_creds_campaign ON honey_creds(campaign_id);

CREATE TABLE IF NOT EXISTS prompts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts TEXT NOT NULL,
	campaign_id TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	model TEXT NOT NULL DEFAULT '',
	prompt_text TEXT NOT NULL DEFAULT '',
	src_ip_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_prompts_ts ON prompts(ts);

CREATE TABLE IF NOT EXISTS uploads (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts TEXT NOT NULL,
	campaign_id TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	sha256 TEXT NOT NULL DEFAULT '',
	size_bytes INTEGER NOT NULL DEFAULT 0,
	filename TEXT NOT NULL DEFAULT '',
	src_ip_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_uploads_ts ON uploads(ts);

CREATE TABLE IF NOT EXISTS auth_attempts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts TEXT NOT NULL,
	campaign_id TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	password TEXT NOT NULL DEFAULT '',
	key_fingerprint TEXT NOT NULL DEFAULT '',
	auth_type TEXT NOT NULL DEFAULT '',
	result TEXT NOT NULL DEFAULT '',
	src_ip_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_ts ON auth_attempts(ts);
`

// OpenStore opens (or creates) a pure-Go SQLite WAL telemetry store at path.
func OpenStore(path string) (*Store, error) {
	if path != "" && path != ":memory:" {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create store dir: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=OFF;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}

	s := &Store{db: db, path: path}
	SetDBSize(s.DBSizeBytes())
	return s, nil
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

type campaignDelta struct {
	firstSeen    time.Time
	lastSeen     time.Time
	actorClass   string
	protocols    []string
	tokensO200k  int64
	tokensClaude int64
	tokensSP     int64
	estUSD       float64
	eventCount   int64
}

func estimateUSD(tokensO200k int64) float64 {
	return CurrentPricing().EstimateUSD(tokensO200k, "frontier")
}

// WriteBatch writes a batch of events in a single transaction, also populating
// prompts, uploads, auth_attempts, and upserting campaign aggregates.
func (s *Store) WriteBatch(events []Event) error {
	if len(events) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	evStmt, err := tx.Prepare(`
		INSERT INTO events (
			ts, schema_version, type, campaign_id, session_id, src_ip_hash, asn,
			protocol, module, persona, canary, template, depth, think_time_ms,
			bytes_sent, stream_completion, tokens_o200k, tokens_claude, tokens_sp,
			estimated, actor_class, fields_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("prepare events insert: %w", err)
	}
	defer evStmt.Close()

	var promptStmt, uploadStmt, authStmt *sql.Stmt
	campDeltas := make(map[string]*campaignDelta)

	for _, ev := range events {
		ts := ev.TS.UTC()
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		tsStr := formatTS(ts)
		sv := ev.SchemaVersion
		if sv == 0 {
			sv = SchemaVersion
		}

		fieldsJSON := "{}"
		if len(ev.Fields) > 0 {
			b, err := json.Marshal(ev.Fields)
			if err != nil {
				return fmt.Errorf("marshal fields: %w", err)
			}
			fieldsJSON = string(b)
		}

		est := 0
		if ev.Estimated {
			est = 1
		}

		if _, err := evStmt.Exec(
			tsStr, sv, ev.Type, ev.CampaignID, ev.SessionID, ev.SrcIPHash, ev.ASN,
			ev.Protocol, ev.Module, ev.Persona, ev.Canary, ev.Template, ev.Depth,
			ev.ThinkTimeMs, ev.BytesSent, ev.StreamCompletion,
			ev.Tokens.O200k, ev.Tokens.Claude, ev.Tokens.SP,
			est, ev.ActorClass, fieldsJSON,
		); err != nil {
			return fmt.Errorf("insert event: %w", err)
		}

		switch ev.Type {
		case "prompt":
			if promptStmt == nil {
				promptStmt, err = tx.Prepare(`
					INSERT INTO prompts (ts, campaign_id, session_id, protocol, model, prompt_text, src_ip_hash)
					VALUES (?, ?, ?, ?, ?, ?, ?)
				`)
				if err != nil {
					return fmt.Errorf("prepare prompts insert: %w", err)
				}
				defer promptStmt.Close()
			}
			model := fieldString(ev.Fields, "model")
			promptText := fieldString(ev.Fields, "prompt")
			if promptText == "" {
				promptText = fieldString(ev.Fields, "prompt_text")
			}
			if _, err := promptStmt.Exec(tsStr, ev.CampaignID, ev.SessionID, ev.Protocol, model, promptText, ev.SrcIPHash); err != nil {
				return fmt.Errorf("insert prompt: %w", err)
			}

		case "upload":
			if uploadStmt == nil {
				uploadStmt, err = tx.Prepare(`
					INSERT INTO uploads (ts, campaign_id, session_id, protocol, sha256, size_bytes, filename, src_ip_hash)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				`)
				if err != nil {
					return fmt.Errorf("prepare uploads insert: %w", err)
				}
				defer uploadStmt.Close()
			}
			sha := fieldString(ev.Fields, "sha256")
			size := fieldInt64(ev.Fields, "size_bytes")
			filename := fieldString(ev.Fields, "filename")
			if _, err := uploadStmt.Exec(tsStr, ev.CampaignID, ev.SessionID, ev.Protocol, sha, size, filename, ev.SrcIPHash); err != nil {
				return fmt.Errorf("insert upload: %w", err)
			}

		case "auth":
			if authStmt == nil {
				authStmt, err = tx.Prepare(`
					INSERT INTO auth_attempts (ts, campaign_id, session_id, protocol, username, password, key_fingerprint, auth_type, result, src_ip_hash)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`)
				if err != nil {
					return fmt.Errorf("prepare auth_attempts insert: %w", err)
				}
				defer authStmt.Close()
			}
			if _, err := authStmt.Exec(
				tsStr, ev.CampaignID, ev.SessionID, ev.Protocol,
				fieldString(ev.Fields, "username"),
				fieldString(ev.Fields, "password"),
				fieldString(ev.Fields, "key_fingerprint"),
				fieldString(ev.Fields, "auth_type"),
				fieldString(ev.Fields, "result"),
				ev.SrcIPHash,
			); err != nil {
				return fmt.Errorf("insert auth_attempt: %w", err)
			}
		}

		if ev.CampaignID != "" {
			d, ok := campDeltas[ev.CampaignID]
			if !ok {
				d = &campaignDelta{firstSeen: ts, lastSeen: ts}
				campDeltas[ev.CampaignID] = d
			}
			if ts.Before(d.firstSeen) {
				d.firstSeen = ts
			}
			if ts.After(d.lastSeen) {
				d.lastSeen = ts
			}
			if ev.ActorClass != "" {
				d.actorClass = ev.ActorClass
			}
			if ev.Protocol != "" && !slices.Contains(d.protocols, ev.Protocol) {
				d.protocols = append(d.protocols, ev.Protocol)
			}
			d.tokensO200k += ev.Tokens.O200k
			d.tokensClaude += ev.Tokens.Claude
			d.tokensSP += ev.Tokens.SP
			d.estUSD += estimateUSD(ev.Tokens.O200k)
			d.eventCount++
		}
	}

	for campID, d := range campDeltas {
		if err := upsertCampaignTx(tx, campID, d); err != nil {
			return fmt.Errorf("upsert campaign %s: %w", campID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	committed = true
	return nil
}

func upsertCampaignTx(tx *sql.Tx, campaignID string, d *campaignDelta) error {
	var (
		firstStr, lastStr, actor, protosJSON string
		tokO, tokC, tokSP, evCount           int64
		estUSD                               float64
	)

	err := tx.QueryRow(`
		SELECT first_seen, last_seen, actor_class, protocols_touched,
		       total_tokens_o200k, total_tokens_claude, total_tokens_sp,
		       est_usd_burned, event_count
		FROM campaigns WHERE campaign_id = ?
	`, campaignID).Scan(&firstStr, &lastStr, &actor, &protosJSON, &tokO, &tokC, &tokSP, &estUSD, &evCount)

	if errors.Is(err, sql.ErrNoRows) {
		protos := d.protocols
		if protos == nil {
			protos = []string{}
		}
		b, err := json.Marshal(protos)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`
			INSERT INTO campaigns (
				campaign_id, first_seen, last_seen, actor_class, protocols_touched,
				kill_chain_depth, total_tokens_o200k, total_tokens_claude, total_tokens_sp,
				est_usd_burned, event_count
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, campaignID, formatTS(d.firstSeen), formatTS(d.lastSeen), d.actorClass, string(b),
			len(protos), d.tokensO200k, d.tokensClaude, d.tokensSP, d.estUSD, d.eventCount)
		return err
	}
	if err != nil {
		return err
	}

	firstSeen := parseTS(firstStr)
	if firstSeen.IsZero() || d.firstSeen.Before(firstSeen) {
		firstSeen = d.firstSeen
	}
	lastSeen := parseTS(lastStr)
	if d.lastSeen.After(lastSeen) {
		lastSeen = d.lastSeen
	}
	if d.actorClass != "" {
		actor = d.actorClass
	}

	var protos []string
	if protosJSON != "" {
		_ = json.Unmarshal([]byte(protosJSON), &protos)
	}
	for _, p := range d.protocols {
		if p != "" && !slices.Contains(protos, p) {
			protos = append(protos, p)
		}
	}
	if protos == nil {
		protos = []string{}
	}
	b, err := json.Marshal(protos)
	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		UPDATE campaigns SET
			first_seen = ?,
			last_seen = ?,
			actor_class = ?,
			protocols_touched = ?,
			kill_chain_depth = ?,
			total_tokens_o200k = ?,
			total_tokens_claude = ?,
			total_tokens_sp = ?,
			est_usd_burned = ?,
			event_count = ?
		WHERE campaign_id = ?
	`, formatTS(firstSeen), formatTS(lastSeen), actor, string(b), len(protos),
		tokO+d.tokensO200k, tokC+d.tokensClaude, tokSP+d.tokensSP,
		estUSD+d.estUSD, evCount+d.eventCount, campaignID)
	return err
}

// SaveShellSession inserts or updates a recorded interactive shell session.
func (s *Store) SaveShellSession(sess ShellSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	started := sess.StartedAt.UTC()
	if started.IsZero() {
		started = time.Now().UTC()
	}
	ended := sess.EndedAt.UTC()
	if ended.IsZero() {
		ended = started
	}

	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO shell_sessions (
			session_id, campaign_id, protocol, username, password, auth_type,
			honey_cred_id, started_at, ended_at, intents_json, mitre_json,
			iocs_json, commands_json, summary_text, cast_blob
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sess.SessionID, sess.CampaignID, sess.Protocol, sess.Username, sess.Password,
		sess.AuthType, sess.HoneyCredID, formatTS(started), formatTS(ended),
		sess.IntentsJSON, sess.MitreJSON, sess.IOCsJSON, sess.CommandsJSON,
		sess.SummaryText, sess.Cast)
	if err != nil {
		return fmt.Errorf("save shell session: %w", err)
	}
	return nil
}

// SaveCred inserts or updates a honey credential record.
func (s *Store) SaveCred(rec CredRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	issuedAt := rec.IssuedAt.UTC()
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC()
	}
	ttlSec := int64(rec.TTL.Seconds())

	_, err := s.db.Exec(`
		INSERT OR REPLACE INTO honey_creds (
			cred_id, username, password, campaign_id, issued_to_fingerprint,
			issued_ip_hash, source_proto, issued_at, ttl_seconds
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.CredID, rec.Username, rec.Password, rec.CampaignID,
		rec.IssuedToFingerprint, rec.IssuedIPHash, rec.SourceProto,
		formatTS(issuedAt), ttlSec)
	if err != nil {
		return fmt.Errorf("save cred: %w", err)
	}
	return nil
}

// LookupCred retrieves a honey credential by cred_id. Returns (rec, false, nil) if missing or expired.
func (s *Store) LookupCred(id string) (CredRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row := s.db.QueryRow(`
		SELECT cred_id, username, password, campaign_id, issued_to_fingerprint,
		       issued_ip_hash, source_proto, issued_at, ttl_seconds
		FROM honey_creds WHERE cred_id = ?
	`, id)
	return scanCredRow(row)
}

// LookupCredByPassword retrieves the most recent honey credential matching pw.
// Returns (rec, false, nil) if missing or expired.
func (s *Store) LookupCredByPassword(pw string) (CredRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row := s.db.QueryRow(`
		SELECT cred_id, username, password, campaign_id, issued_to_fingerprint,
		       issued_ip_hash, source_proto, issued_at, ttl_seconds
		FROM honey_creds WHERE password = ?
		ORDER BY issued_at DESC LIMIT 1
	`, pw)
	return scanCredRow(row)
}

func scanCredRow(row *sql.Row) (CredRecord, bool, error) {
	var (
		rec       CredRecord
		issuedStr string
		ttlSec    int64
	)
	err := row.Scan(
		&rec.CredID, &rec.Username, &rec.Password, &rec.CampaignID,
		&rec.IssuedToFingerprint, &rec.IssuedIPHash, &rec.SourceProto,
		&issuedStr, &ttlSec,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return CredRecord{}, false, nil
	}
	if err != nil {
		return CredRecord{}, false, err
	}
	rec.IssuedAt = parseTS(issuedStr)
	rec.TTL = time.Duration(ttlSec) * time.Second
	if rec.TTL > 0 && !rec.IssuedAt.IsZero() && time.Now().UTC().After(rec.IssuedAt.Add(rec.TTL)) {
		return CredRecord{}, false, nil
	}
	return rec, true, nil
}

// LinkCampaign ensures campaignID exists and associates protocol/actorClass with it.
func (s *Store) LinkCampaign(campaignID, protocol, actorClass string, now time.Time) error {
	if campaignID == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	d := &campaignDelta{
		firstSeen:  now,
		lastSeen:   now,
		actorClass: actorClass,
	}
	if protocol != "" {
		d.protocols = []string{protocol}
	}
	if err := upsertCampaignTx(tx, campaignID, d); err != nil {
		return fmt.Errorf("link campaign: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	committed = true
	return nil
}

// ListCampaigns returns up to limit campaigns ordered by most recent activity.
func (s *Store) ListCampaigns(limit int) ([]Campaign, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query(`
		SELECT campaign_id, first_seen, last_seen, actor_class, protocols_touched,
		       kill_chain_depth, total_tokens_o200k, total_tokens_claude, total_tokens_sp,
		       est_usd_burned, event_count
		FROM campaigns
		ORDER BY last_seen DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list campaigns: %w", err)
	}
	defer rows.Close()

	var out []Campaign
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func scanCampaign(rows *sql.Rows) (Campaign, error) {
	var (
		c          Campaign
		firstStr   string
		lastStr    string
		protosJSON string
	)
	if err := rows.Scan(
		&c.CampaignID, &firstStr, &lastStr, &c.ActorClass, &protosJSON,
		&c.KillChainDepth, &c.TotalTokensO200k, &c.TotalTokensClaud, &c.TotalTokensSP,
		&c.EstUSDBurned, &c.EventCount,
	); err != nil {
		return Campaign{}, err
	}
	c.FirstSeen = parseTS(firstStr)
	c.LastSeen = parseTS(lastStr)
	if protosJSON != "" {
		_ = json.Unmarshal([]byte(protosJSON), &c.ProtocolsTouched)
	}
	if c.ProtocolsTouched == nil {
		c.ProtocolsTouched = []string{}
	}
	return c, nil
}

// GetSession retrieves a shell session by session_id.
func (s *Store) GetSession(sessionID string) (ShellSession, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row := s.db.QueryRow(`
		SELECT session_id, campaign_id, protocol, username, password, auth_type,
		       honey_cred_id, started_at, ended_at, intents_json, mitre_json,
		       iocs_json, commands_json, summary_text, cast_blob
		FROM shell_sessions WHERE session_id = ?
	`, sessionID)

	var (
		sess                 ShellSession
		startedStr, endedStr string
	)
	err := row.Scan(
		&sess.SessionID, &sess.CampaignID, &sess.Protocol, &sess.Username, &sess.Password,
		&sess.AuthType, &sess.HoneyCredID, &startedStr, &endedStr,
		&sess.IntentsJSON, &sess.MitreJSON, &sess.IOCsJSON, &sess.CommandsJSON,
		&sess.SummaryText, &sess.Cast,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ShellSession{}, false, nil
	}
	if err != nil {
		return ShellSession{}, false, fmt.Errorf("get session: %w", err)
	}
	sess.StartedAt = parseTS(startedStr)
	sess.EndedAt = parseTS(endedStr)
	return sess, true, nil
}

// ListSessions returns up to limit shell sessions ordered by newest first.
func (s *Store) ListSessions(limit int) ([]ShellSession, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.listSessionsLocked(limit, "")
}

func (s *Store) listSessionsLocked(limit int, sinceStr string) ([]ShellSession, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if sinceStr != "" {
		rows, err = s.db.Query(`
			SELECT session_id, campaign_id, protocol, username, password, auth_type,
			       honey_cred_id, started_at, ended_at, intents_json, mitre_json,
			       iocs_json, commands_json, summary_text, cast_blob
			FROM shell_sessions
			WHERE started_at >= ?
			ORDER BY started_at DESC
			LIMIT ?
		`, sinceStr, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT session_id, campaign_id, protocol, username, password, auth_type,
			       honey_cred_id, started_at, ended_at, intents_json, mitre_json,
			       iocs_json, commands_json, summary_text, cast_blob
			FROM shell_sessions
			ORDER BY started_at DESC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()

	var out []ShellSession
	for rows.Next() {
		var (
			sess                 ShellSession
			startedStr, endedStr string
		)
		if err := rows.Scan(
			&sess.SessionID, &sess.CampaignID, &sess.Protocol, &sess.Username, &sess.Password,
			&sess.AuthType, &sess.HoneyCredID, &startedStr, &endedStr,
			&sess.IntentsJSON, &sess.MitreJSON, &sess.IOCsJSON, &sess.CommandsJSON,
			&sess.SummaryText, &sess.Cast,
		); err != nil {
			return nil, err
		}
		sess.StartedAt = parseTS(startedStr)
		sess.EndedAt = parseTS(endedStr)
		out = append(out, sess)
	}
	return out, rows.Err()
}

// Report aggregates telemetry metrics starting from since (inclusive).
func (s *Store) Report(since time.Time) (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	sinceUTC := since.UTC()
	sinceStr := formatTS(sinceUTC)

	rep := Report{
		Since:        sinceUTC,
		Until:        now,
		ByProtocol:   make(map[string]int64),
		ByActorClass: make(map[string]int64),
	}

	err := s.db.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(tokens_o200k), 0),
			COALESCE(SUM(tokens_claude), 0),
			COALESCE(SUM(tokens_sp), 0),
			COALESCE(SUM(CASE WHEN type = 'cred_issued' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN type = 'cred_redeemed' THEN 1 ELSE 0 END), 0)
		FROM events WHERE ts >= ?
	`, sinceStr).Scan(
		&rep.TotalEvents,
		&rep.TokensO200k,
		&rep.TokensClaude,
		&rep.TokensSP,
		&rep.CredsIssued,
		&rep.CredsRedeemed,
	)
	if err != nil {
		return Report{}, fmt.Errorf("aggregate events: %w", err)
	}
	rep.EstUSDBurned = estimateUSD(rep.TokensO200k)

	protoRows, err := s.db.Query(`
		SELECT protocol, COUNT(*) FROM events
		WHERE ts >= ? AND protocol != ''
		GROUP BY protocol
	`, sinceStr)
	if err != nil {
		return Report{}, fmt.Errorf("aggregate by protocol: %w", err)
	}
	for protoRows.Next() {
		var p string
		var cnt int64
		if err := protoRows.Scan(&p, &cnt); err != nil {
			_ = protoRows.Close()
			return Report{}, err
		}
		rep.ByProtocol[p] = cnt
	}
	_ = protoRows.Close()

	actorRows, err := s.db.Query(`
		SELECT actor_class, COUNT(*) FROM events
		WHERE ts >= ? AND actor_class != ''
		GROUP BY actor_class
	`, sinceStr)
	if err != nil {
		return Report{}, fmt.Errorf("aggregate by actor class: %w", err)
	}
	for actorRows.Next() {
		var a string
		var cnt int64
		if err := actorRows.Scan(&a, &cnt); err != nil {
			_ = actorRows.Close()
			return Report{}, err
		}
		rep.ByActorClass[a] = cnt
	}
	_ = actorRows.Close()

	if err := s.db.QueryRow(`SELECT COUNT(*) FROM prompts WHERE ts >= ?`, sinceStr).Scan(&rep.TotalPrompts); err != nil {
		return Report{}, fmt.Errorf("count prompts: %w", err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM uploads WHERE ts >= ?`, sinceStr).Scan(&rep.TotalUploads); err != nil {
		return Report{}, fmt.Errorf("count uploads: %w", err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM shell_sessions WHERE started_at >= ?`, sinceStr).Scan(&rep.TotalSessions); err != nil {
		return Report{}, fmt.Errorf("count sessions: %w", err)
	}
	if err := s.db.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN kill_chain_depth >= 2 THEN 1 ELSE 0 END), 0)
		FROM campaigns WHERE last_seen >= ?
	`, sinceStr).Scan(&rep.TotalCampaigns, &rep.CrossProtoCampaign); err != nil {
		return Report{}, fmt.Errorf("count campaigns: %w", err)
	}

	campRows, err := s.db.Query(`
		SELECT campaign_id, first_seen, last_seen, actor_class, protocols_touched,
		       kill_chain_depth, total_tokens_o200k, total_tokens_claude, total_tokens_sp,
		       est_usd_burned, event_count
		FROM campaigns
		WHERE last_seen >= ?
		ORDER BY kill_chain_depth DESC, total_tokens_o200k DESC, last_seen DESC
		LIMIT 20
	`, sinceStr)
	if err != nil {
		return Report{}, fmt.Errorf("query top campaigns: %w", err)
	}
	for campRows.Next() {
		c, err := scanCampaign(campRows)
		if err != nil {
			_ = campRows.Close()
			return Report{}, err
		}
		rep.TopCampaigns = append(rep.TopCampaigns, c)
	}
	_ = campRows.Close()

	sessions, err := s.listSessionsLocked(20, sinceStr)
	if err != nil {
		return Report{}, err
	}
	rep.RecentSessions = sessions

	return rep, nil
}

// RunRetention performs an immediate retention pass and then repeats hourly until ctx is cancelled.
func (s *Store) RunRetention(ctx context.Context, cfg RetentionConfig) {
	s.pruneOnce(cfg)

	ticker := time.NewTicker(defaultRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pruneOnce(cfg)
		}
	}
}

func (s *Store) pruneOnce(cfg RetentionConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.RetentionDays > 0 {
		cutoff := formatTS(time.Now().UTC().Add(-time.Duration(cfg.RetentionDays) * 24 * time.Hour))
		_, _ = s.db.Exec(`DELETE FROM events WHERE ts < ?`, cutoff)
		_, _ = s.db.Exec(`DELETE FROM prompts WHERE ts < ?`, cutoff)
		_, _ = s.db.Exec(`DELETE FROM uploads WHERE ts < ?`, cutoff)
		_, _ = s.db.Exec(`DELETE FROM auth_attempts WHERE ts < ?`, cutoff)
		_, _ = s.db.Exec(`DELETE FROM shell_sessions WHERE ended_at < ?`, cutoff)
		_, _ = s.db.Exec(`DELETE FROM honey_creds WHERE issued_at < ?`, cutoff)
		_, _ = s.db.Exec(`DELETE FROM campaigns WHERE last_seen < ?`, cutoff)
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}

	if cfg.MaxDBSizeMB > 0 {
		limitBytes := int64(cfg.MaxDBSizeMB) * 1024 * 1024
		for s.dbSizeBytesLocked() > limitBytes {
			res, err := s.db.Exec(`
				DELETE FROM events WHERE id IN (
					SELECT id FROM events ORDER BY id ASC LIMIT ?
				)
			`, retentionDeleteBatch)
			if err != nil {
				break
			}
			affected, err := res.RowsAffected()
			if err != nil || affected == 0 {
				break
			}
			_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
			_, _ = s.db.Exec(`VACUUM`)
			if s.dbSizeBytesLocked() > limitBytes && affected < retentionDeleteBatch {
				break
			}
		}
	}

	SetDBSize(s.dbSizeBytesLocked())
}

// Backup writes a consistent snapshot of the database to path using VACUUM INTO.
func (s *Store) Backup(path string) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create backup dir: %w", err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.db.Exec(`VACUUM INTO ?`, path); err != nil {
		return fmt.Errorf("vacuum into %s: %w", path, err)
	}
	return nil
}

// DBSizeBytes returns the total on-disk size of the database file including WAL and SHM files.
func (s *Store) DBSizeBytes() int64 {
	return s.dbSizeBytesLocked()
}

func (s *Store) dbSizeBytesLocked() int64 {
	if s.path == "" || s.path == ":memory:" {
		return 0
	}
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, err := os.Stat(s.path + suffix); err == nil {
			total += info.Size()
		}
	}
	return total
}

func formatTS(t time.Time) string {
	return t.UTC().Format(fixedTSLayout)
}

func parseTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(fixedTSLayout, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func fieldString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func fieldInt64(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	case int32:
		return int64(x)
	case uint64:
		return int64(x)
	case float64:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	default:
		return 0
	}
}


func (s *Store) ListEvents(campaignID, eventType, search string, since time.Time, limit, offset int) ([]EventRecord, int64, error) {
	return s.ListEventsFiltered(campaignID, "", eventType, search, since, limit, offset)
}

func (s *Store) ListEventsFiltered(campaignID, protocol, eventType, search string, since time.Time, limit, offset int) ([]EventRecord, int64, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	conditions := make([]string, 0, 5)
	args := make([]any, 0, 8)
	if campaignID != "" {
		conditions = append(conditions, "campaign_id = ?")
		args = append(args, campaignID)
	}
	if protocol != "" {
		conditions = append(conditions, "protocol = ?")
		args = append(args, protocol)
	}
	if eventType != "" {
		conditions = append(conditions, "type = ?")
		args = append(args, eventType)
	}
	if !since.IsZero() {
		conditions = append(conditions, "ts >= ?")
		args = append(args, formatTS(since.UTC()))
	}
	if search != "" {
		conditions = append(conditions, "(fields_json LIKE ? OR protocol LIKE ? OR actor_class LIKE ? OR type LIKE ? OR session_id LIKE ? OR campaign_id LIKE ?)")
		like := "%" + search + "%"
		args = append(args, like, like, like, like, like, like)
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM events"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count events: %w", err)
	}

	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT id, ts, type, campaign_id, session_id, src_ip_hash, asn, protocol,
		       module, persona, canary, template, depth, think_time_ms, bytes_sent,
		       stream_completion, tokens_o200k, tokens_claude, tokens_sp, estimated,
		       actor_class, fields_json
		FROM events`+where+`
		ORDER BY ts DESC, id DESC
		LIMIT ? OFFSET ?
	`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()

	out := make([]EventRecord, 0, limit)
	for rows.Next() {
		var ev EventRecord
		var ts, fieldsJSON string
		var estimated int
		if err := rows.Scan(
			&ev.ID, &ts, &ev.Type, &ev.CampaignID, &ev.SessionID, &ev.SrcIPHash, &ev.ASN,
			&ev.Protocol, &ev.Module, &ev.Persona, &ev.Canary, &ev.Template, &ev.Depth,
			&ev.ThinkTimeMs, &ev.BytesSent, &ev.StreamCompletion, &ev.TokensO200k,
			&ev.TokensClaude, &ev.TokensSP, &estimated, &ev.ActorClass, &fieldsJSON,
		); err != nil {
			return nil, 0, fmt.Errorf("scan event: %w", err)
		}
		ev.TS = parseTS(ts)
		ev.Estimated = estimated != 0
		if fieldsJSON != "" {
			if err := json.Unmarshal([]byte(fieldsJSON), &ev.Fields); err != nil {
				ev.Fields = map[string]any{"_decode_error": true}
			}
		}
		if ev.Fields == nil {
			ev.Fields = map[string]any{}
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate events: %w", err)
	}
	return out, total, nil
}

// PromptRecord represents a captured LLM prompt from prompts table.
type PromptRecord struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	CampaignID string    `json:"campaign_id"`
	SessionID  string    `json:"session_id"`
	Protocol   string    `json:"protocol"`
	Model      string    `json:"model"`
	PromptText string    `json:"prompt_text"`
	SrcIPHash  string    `json:"src_ip_hash"`
}

// AuthAttemptRecord represents a captured authentication attempt.
type AuthAttemptRecord struct {
	ID             int64     `json:"id"`
	TS             time.Time `json:"ts"`
	CampaignID     string    `json:"campaign_id"`
	SessionID      string    `json:"session_id"`
	Protocol       string    `json:"protocol"`
	Username       string    `json:"username"`
	Password       string    `json:"password"`
	KeyFingerprint string    `json:"key_fingerprint"`
	AuthType       string    `json:"auth_type"`
	Result         string    `json:"result"`
	SrcIPHash      string    `json:"src_ip_hash"`
}

// UploadRecord represents a quarantined uploaded file metadata record.
type UploadRecord struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	CampaignID string    `json:"campaign_id"`
	SessionID  string    `json:"session_id"`
	Protocol   string    `json:"protocol"`
	SHA256     string    `json:"sha256"`
	SizeBytes  int64     `json:"size_bytes"`
	Filename   string    `json:"filename"`
	SrcIPHash  string    `json:"src_ip_hash"`
}

// ListPrompts returns paginated LLM prompts captured in the prompts table.
func (s *Store) ListPrompts(campaignID, search string, since time.Time, limit, offset int) ([]PromptRecord, int64, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	conditions := make([]string, 0, 3)
	args := make([]any, 0, 6)
	if campaignID != "" {
		conditions = append(conditions, "campaign_id = ?")
		args = append(args, campaignID)
	}
	if !since.IsZero() {
		conditions = append(conditions, "ts >= ?")
		args = append(args, formatTS(since.UTC()))
	}
	if search != "" {
		conditions = append(conditions, "(prompt_text LIKE ? OR model LIKE ? OR protocol LIKE ? OR campaign_id LIKE ?)")
		like := "%" + search + "%"
		args = append(args, like, like, like, like)
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM prompts"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count prompts: %w", err)
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT id, ts, campaign_id, session_id, protocol, model, prompt_text, src_ip_hash
		FROM prompts`+where+`
		ORDER BY ts DESC, id DESC
		LIMIT ? OFFSET ?
	`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list prompts: %w", err)
	}
	defer rows.Close()

	out := make([]PromptRecord, 0, limit)
	for rows.Next() {
		var p PromptRecord
		var ts string
		if err := rows.Scan(&p.ID, &ts, &p.CampaignID, &p.SessionID, &p.Protocol, &p.Model, &p.PromptText, &p.SrcIPHash); err != nil {
			return nil, 0, fmt.Errorf("scan prompt: %w", err)
		}
		p.TS = parseTS(ts)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate prompts: %w", err)
	}
	return out, total, nil
}

// ListAuthAttempts returns paginated authentication attempts from auth_attempts table.
func (s *Store) ListAuthAttempts(campaignID, protocol, search string, since time.Time, limit, offset int) ([]AuthAttemptRecord, int64, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	conditions := make([]string, 0, 4)
	args := make([]any, 0, 8)
	if campaignID != "" {
		conditions = append(conditions, "campaign_id = ?")
		args = append(args, campaignID)
	}
	if protocol != "" {
		conditions = append(conditions, "protocol = ?")
		args = append(args, protocol)
	}
	if !since.IsZero() {
		conditions = append(conditions, "ts >= ?")
		args = append(args, formatTS(since.UTC()))
	}
	if search != "" {
		conditions = append(conditions, "(username LIKE ? OR password LIKE ? OR key_fingerprint LIKE ? OR auth_type LIKE ? OR result LIKE ? OR protocol LIKE ?)")
		like := "%" + search + "%"
		args = append(args, like, like, like, like, like, like)
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM auth_attempts"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count auth_attempts: %w", err)
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT id, ts, campaign_id, session_id, protocol, username, password, key_fingerprint, auth_type, result, src_ip_hash
		FROM auth_attempts`+where+`
		ORDER BY ts DESC, id DESC
		LIMIT ? OFFSET ?
	`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list auth_attempts: %w", err)
	}
	defer rows.Close()

	out := make([]AuthAttemptRecord, 0, limit)
	for rows.Next() {
		var a AuthAttemptRecord
		var ts string
		if err := rows.Scan(&a.ID, &ts, &a.CampaignID, &a.SessionID, &a.Protocol, &a.Username, &a.Password, &a.KeyFingerprint, &a.AuthType, &a.Result, &a.SrcIPHash); err != nil {
			return nil, 0, fmt.Errorf("scan auth_attempt: %w", err)
		}
		a.TS = parseTS(ts)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate auth_attempts: %w", err)
	}
	return out, total, nil
}

// ListUploads returns paginated quarantined upload metadata records.
func (s *Store) ListUploads(campaignID, search string, since time.Time, limit, offset int) ([]UploadRecord, int64, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	conditions := make([]string, 0, 3)
	args := make([]any, 0, 6)
	if campaignID != "" {
		conditions = append(conditions, "campaign_id = ?")
		args = append(args, campaignID)
	}
	if !since.IsZero() {
		conditions = append(conditions, "ts >= ?")
		args = append(args, formatTS(since.UTC()))
	}
	if search != "" {
		conditions = append(conditions, "(filename LIKE ? OR sha256 LIKE ? OR protocol LIKE ? OR campaign_id LIKE ?)")
		like := "%" + search + "%"
		args = append(args, like, like, like, like)
	}
	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM uploads"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count uploads: %w", err)
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`
		SELECT id, ts, campaign_id, session_id, protocol, sha256, size_bytes, filename, src_ip_hash
		FROM uploads`+where+`
		ORDER BY ts DESC, id DESC
		LIMIT ? OFFSET ?
	`, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list uploads: %w", err)
	}
	defer rows.Close()

	out := make([]UploadRecord, 0, limit)
	for rows.Next() {
		var u UploadRecord
		var ts string
		if err := rows.Scan(&u.ID, &ts, &u.CampaignID, &u.SessionID, &u.Protocol, &u.SHA256, &u.SizeBytes, &u.Filename, &u.SrcIPHash); err != nil {
			return nil, 0, fmt.Errorf("scan upload: %w", err)
		}
		u.TS = parseTS(ts)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate uploads: %w", err)
	}
	return out, total, nil
}

