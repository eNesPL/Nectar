package classify

import (
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxEntries     = 10000
	defaultEntryTTL       = 10 * time.Minute
	massScanWindow        = 5 * time.Second
	massScanMinInWindow   = 10
	massScanAvgInterval   = 150 * time.Millisecond
	massScanMinIntervals  = 4 // >= 5 requests
	maxStoredTimestamps   = 64
	maxStoredIntervals    = 32
)

var aiCrawlerTokens = []string{
	"gptbot",
	"claudebot",
	"claude-web",
	"oai-searchbot",
	"chatgpt-user",
	"perplexitybot",
	"deepseek",
	"bytespider",
	"ccbot",
	"google-extended",
	"anthropic-ai",
}

var scannerTokens = []string{
	"nuclei",
	"sqlmap",
	"nikto",
	"nmap",
	"masscan",
	"zgrab",
	"gobuster",
	"ffuf",
	"curl/",
	"python-requests",
	"python-httpx",
	"go-http-client",
}

var headlessTokens = []string{
	"headlesschrome",
	"phantomjs",
	"playwright",
	"puppeteer",
	"selenium",
}

// Signals holds behavioral and fingerprint indicators for actor classification.
type Signals struct {
	UserAgent     string
	JA4           string
	ThinkTime     time.Duration
	IsSEOWebBot   bool
	RequestCount  int
	HitCanary     bool
	RedeemedCred  bool
	AvgDepth      float64
	HasShellInput bool
}

// Classify categorizes an actor into one of:
// seo_bot, ai_crawler, reasoning_agent, ai_agent, bot, scanner, human, unknown.
func Classify(s Signals) string {
	if s.IsSEOWebBot {
		return "seo_bot"
	}

	ua := strings.ToLower(s.UserAgent)

	if containsAny(ua, aiCrawlerTokens) {
		return "ai_crawler"
	}

	browser := isBrowserUA(ua)
	scannerUA := containsAny(ua, scannerTokens)
	headlessUA := containsAny(ua, headlessTokens)
	suspicious := s.HitCanary || s.RedeemedCred || s.HasShellInput || s.AvgDepth >= 2

	// Behavioral think-time thresholds for AI agents / reasoning models.
	if s.ThinkTime >= 15*time.Second {
		if browser && !suspicious && !scannerUA && !headlessUA {
			return "human"
		}
		return "reasoning_agent"
	}
	if s.ThinkTime >= 2*time.Second {
		if browser && !suspicious && !scannerUA && !headlessUA {
			return "human"
		}
		return "ai_agent"
	}

	// Fast automated traffic (<200ms with multiple requests).
	if s.ThinkTime > 0 && s.ThinkTime < 200*time.Millisecond && s.RequestCount >= 2 {
		if scannerUA {
			return "scanner"
		}
		return "bot"
	}

	// Known scanner UAs (when without AI agent think-time behavior).
	if scannerUA {
		return "scanner"
	}

	// Cross-protocol honey-cred redemption strongly suggests an intelligent parser/agent.
	if s.RedeemedCred {
		return "ai_agent"
	}

	// Headless browser automation.
	if headlessUA {
		return "bot"
	}

	// Repeated canary hits without AI think-time indicate an automated bot.
	if s.HitCanary && s.RequestCount >= 2 {
		return "bot"
	}

	// Likely human browsing normal pages with a standard browser UA.
	if browser && !suspicious {
		return "human"
	}

	return "unknown"
}

func containsAny(s string, needles []string) bool {
	if s == "" {
		return false
	}
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func isBrowserUA(ua string) bool {
	if ua == "" || !strings.Contains(ua, "mozilla/") {
		return false
	}
	if strings.Contains(ua, "bot") || strings.Contains(ua, "crawler") || strings.Contains(ua, "spider") {
		return false
	}
	if containsAny(ua, headlessTokens) || containsAny(ua, scannerTokens) || containsAny(ua, aiCrawlerTokens) {
		return false
	}
	return strings.Contains(ua, "chrome/") ||
		strings.Contains(ua, "firefox/") ||
		strings.Contains(ua, "safari/") ||
		strings.Contains(ua, "edg/")
}

type ipState struct {
	lastSeen   time.Time
	timestamps []time.Time
	intervals  []time.Duration
}

// Tracker records per-IP timing and detects mass scanners for pre-auth tarpit routing.
type Tracker struct {
	mu         sync.Mutex
	entries    map[string]*ipState
	maxEntries int
	ttl        time.Duration
	lastPrune  time.Time
}

// NewTracker constructs a thread-safe behavioral timing tracker with bounded memory.
func NewTracker() *Tracker {
	return &Tracker{
		entries:    make(map[string]*ipState),
		maxEntries: defaultMaxEntries,
		ttl:        defaultEntryTTL,
	}
}

// Observe records an event from ipHash at timestamp now and returns the elapsed
// think time since the previous event (or 0 on the first observation).
func (t *Tracker) Observe(ipHash string, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.entries == nil {
		t.entries = make(map[string]*ipState)
		t.maxEntries = defaultMaxEntries
		t.ttl = defaultEntryTTL
	}

	if len(t.entries) >= t.maxEntries || (!t.lastPrune.IsZero() && now.Sub(t.lastPrune) >= t.ttl/2) {
		t.pruneLocked(now)
	}
	if t.lastPrune.IsZero() {
		t.lastPrune = now
	}

	st, ok := t.entries[ipHash]
	if !ok {
		if len(t.entries) >= t.maxEntries {
			t.evictOldestLocked()
		}
		t.entries[ipHash] = &ipState{
			lastSeen:   now,
			timestamps: []time.Time{now},
		}
		return 0
	}

	think := now.Sub(st.lastSeen)
	if think < 0 {
		think = 0
	}
	st.lastSeen = now

	st.timestamps = append(st.timestamps, now)
	if len(st.timestamps) > maxStoredTimestamps {
		st.timestamps = append(st.timestamps[:0], st.timestamps[len(st.timestamps)-maxStoredTimestamps:]...)
	}

	st.intervals = append(st.intervals, think)
	if len(st.intervals) > maxStoredIntervals {
		st.intervals = append(st.intervals[:0], st.intervals[len(st.intervals)-maxStoredIntervals:]...)
	}

	return think
}

// IsMassScanner reports whether ipHash exhibits high-frequency scanning behavior:
// at least 10 events within 5 seconds, or an average interval below 150 ms over >= 5 requests.
func (t *Tracker) IsMassScanner(ipHash string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.entries[ipHash]
	if !ok || len(st.timestamps) == 0 {
		return false
	}

	// Condition 1: >= 10 events within a 5s sliding window ending at latest timestamp.
	latest := st.timestamps[len(st.timestamps)-1]
	inWindow := 0
	for i := len(st.timestamps) - 1; i >= 0; i-- {
		if latest.Sub(st.timestamps[i]) <= massScanWindow {
			inWindow++
		} else {
			break
		}
	}
	if inWindow >= massScanMinInWindow {
		return true
	}

	// Condition 2: average interval < 150ms across >= 5 requests (>= 4 intervals).
	if len(st.intervals) >= massScanMinIntervals {
		var total time.Duration
		for _, d := range st.intervals {
			total += d
		}
		avg := total / time.Duration(len(st.intervals))
		if avg < massScanAvgInterval {
			return true
		}
	}

	return false
}

func (t *Tracker) pruneLocked(now time.Time) {
	t.lastPrune = now
	for k, st := range t.entries {
		if now.Sub(st.lastSeen) > t.ttl {
			delete(t.entries, k)
		}
	}
}

func (t *Tracker) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, st := range t.entries {
		if first || st.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = st.lastSeen
			first = false
		}
	}
	if !first {
		delete(t.entries, oldestKey)
	}
}
