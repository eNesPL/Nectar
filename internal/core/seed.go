package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"
)

const ipSaltPeriodSeconds = 30 * 86400

// Seeder derives deterministic HMAC-SHA256 seeds, PRNGs, MACs, and rotating IP hashes.
// It supports dual secrets (current + previous) for zero-downtime secret rotation.
type Seeder struct {
	current  []byte
	previous []byte
}

// NewSeeder creates a Seeder with a current secret and an optional previous secret.
func NewSeeder(current, previous []byte) *Seeder {
	cur := make([]byte, len(current))
	copy(cur, current)
	var prev []byte
	if len(previous) > 0 {
		prev = make([]byte, len(previous))
		copy(prev, previous)
	}
	return &Seeder{current: cur, previous: prev}
}

// HasPrevious reports whether a previous secret is configured for rotation.
func (s *Seeder) HasPrevious() bool {
	return len(s.previous) > 0
}

// Seed returns HMAC-SHA256(current, protocol + ":" + resource).
func (s *Seeder) Seed(protocol, resource string) [32]byte {
	return mac32(s.current, protocol+":"+resource)
}

// SeedPrevious returns HMAC-SHA256(previous, protocol + ":" + resource), or ok=false if no previous secret is set.
func (s *Seeder) SeedPrevious(protocol, resource string) ([32]byte, bool) {
	if len(s.previous) == 0 {
		return [32]byte{}, false
	}
	return mac32(s.previous, protocol+":"+resource), true
}

// Rand returns a deterministic ChaCha8 PRNG seeded from protocol and resource.
func (s *Seeder) Rand(protocol, resource string) *rand.Rand {
	seed := s.Seed(protocol, resource)
	return rand.New(rand.NewChaCha8(seed))
}

// MAC computes HMAC-SHA256(current, strings.Join(parts, "\x00")).
func (s *Seeder) MAC(parts ...string) []byte {
	sum := mac32(s.current, strings.Join(parts, "\x00"))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// MACPrevious computes HMAC-SHA256(previous, strings.Join(parts, "\x00")), returning nil if no previous secret is set.
func (s *Seeder) MACPrevious(parts ...string) []byte {
	if len(s.previous) == 0 {
		return nil
	}
	sum := mac32(s.previous, strings.Join(parts, "\x00"))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// IPHash returns a 16-hex-char pseudonymized hash of ip using a 30-day rotating salt derived from current.
func (s *Seeder) IPHash(ip string, now time.Time) string {
	period := strconv.FormatInt(now.Unix()/ipSaltPeriodSeconds, 10)
	salt := s.MAC("ipsalt", period)
	sum := mac32(salt, ip)
	return hex.EncodeToString(sum[:8])
}

func mac32(key []byte, msg string) [32]byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	var out [32]byte
	h.Sum(out[:0])
	return out
}
