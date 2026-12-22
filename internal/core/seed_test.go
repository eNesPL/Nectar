package core

import (
	"bytes"
	"testing"
	"time"
)

func TestSeederDeterminismAndSeparation(t *testing.T) {
	sec := []byte("super-secret-current-key")
	s := NewSeeder(sec, nil)

	// Mutating caller slice must not affect seeder.
	sec[0] ^= 0xff

	a := s.Seed("http", "/internal-docs/auth")
	b := s.Seed("http", "/internal-docs/auth")
	if a != b {
		t.Fatalf("expected identical seeds for same input")
	}

	c := s.Seed("http", "/internal-docs/billing")
	if a == c {
		t.Fatalf("expected different seeds for different resources")
	}

	d := s.Seed("mcp", "/internal-docs/auth")
	if a == d {
		t.Fatalf("expected different seeds for different protocols")
	}

	// Verify defensive copy worked against fresh seeder with original bytes.
	s2 := NewSeeder([]byte("super-secret-current-key"), nil)
	if s2.Seed("http", "/internal-docs/auth") != a {
		t.Fatalf("caller buffer mutation leaked into seeder")
	}

	// Rand determinism.
	r1 := s.Rand("ssh", "/etc/passwd")
	r2 := s.Rand("ssh", "/etc/passwd")
	for i := 0; i < 8; i++ {
		if r1.Uint64() != r2.Uint64() {
			t.Fatalf("Rand stream diverged at step %d", i)
		}
	}
}

func TestSeederPreviousAndMAC(t *testing.T) {
	sNoPrev := NewSeeder([]byte("cur"), nil)
	if sNoPrev.HasPrevious() {
		t.Fatal("expected HasPrevious() == false")
	}
	if _, ok := sNoPrev.SeedPrevious("http", "/"); ok {
		t.Fatal("expected SeedPrevious ok == false")
	}
	if m := sNoPrev.MACPrevious("a", "b"); m != nil {
		t.Fatalf("expected nil MACPrevious, got %v", m)
	}

	s := NewSeeder([]byte("cur"), []byte("prev"))
	if !s.HasPrevious() {
		t.Fatal("expected HasPrevious() == true")
	}
	prevSeed, ok := s.SeedPrevious("http", "/a")
	if !ok {
		t.Fatal("expected SeedPrevious ok == true")
	}
	if prevSeed == s.Seed("http", "/a") {
		t.Fatal("expected different seed between current and previous secret")
	}

	m1 := s.MAC("hc", "user1", "pass1")
	m2 := s.MAC("hc", "user1", "pass1")
	if !bytes.Equal(m1, m2) {
		t.Fatal("MAC not deterministic")
	}
	mPrev := s.MACPrevious("hc", "user1", "pass1")
	if len(mPrev) != 32 || bytes.Equal(m1, mPrev) {
		t.Fatal("unexpected MACPrevious result")
	}
}

func TestSeederIPHashRotation(t *testing.T) {
	s := NewSeeder([]byte("ip-hash-secret"), nil)
	t0 := time.Unix(1_790_000_000, 0)
	h1 := s.IPHash("203.0.113.10", t0)
	h2 := s.IPHash("203.0.113.10", t0.Add(time.Hour))
	if len(h1) != 16 {
		t.Fatalf("expected 16 hex chars, got %d (%q)", len(h1), h1)
	}
	if h1 != h2 {
		t.Fatalf("expected stable hash within same period: %q vs %q", h1, h2)
	}

	hOtherIP := s.IPHash("203.0.113.11", t0)
	if h1 == hOtherIP {
		t.Fatal("expected distinct hashes for distinct IPs")
	}

	hNextPeriod := s.IPHash("203.0.113.10", t0.Add(31*24*time.Hour))
	if h1 == hNextPeriod {
		t.Fatal("expected rotated hash after 30-day period")
	}
}
