package classify

import "time"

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

// Tracker records per-IP timing and detects mass scanners for pre-auth tarpit routing.
type Tracker struct{}

func Classify(s Signals) string               { panic("TODO") }
func NewTracker() *Tracker                    { panic("TODO") }
func (t *Tracker) Observe(ipHash string, now time.Time) time.Duration {
	panic("TODO")
}
func (t *Tracker) IsMassScanner(ipHash string) bool { panic("TODO") }
