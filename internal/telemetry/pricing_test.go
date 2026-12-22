package telemetry

import (
	"math"
	"path/filepath"
	"testing"
)

func almostEqual(a, b, eps float64) bool {
	return math.Abs(a-b) <= eps
}

func TestLoadPricingFromRepoRoot(t *testing.T) {
	path := filepath.Join("..", "..", "pricing.yaml")
	p, err := LoadPricing(path)
	if err != nil {
		t.Fatalf("LoadPricing(%q): %v", path, err)
	}
	if p.SchemaVersion != 1 {
		t.Errorf("SchemaVersion = %d, want 1", p.SchemaVersion)
	}
	if p.Currency != "USD" {
		t.Errorf("Currency = %q, want USD", p.Currency)
	}

	const oneMillion = 1_000_000
	cases := []struct {
		tier string
		want float64
	}{
		{tier: "mini", want: 0.15},
		{tier: "frontier", want: 2.50},
		{tier: "reasoning", want: 10.00},
		{tier: "", want: 2.50},
		{tier: "unknown-tier", want: 2.50},
	}
	for _, tc := range cases {
		got := p.EstimateUSD(oneMillion, tc.tier)
		if !almostEqual(got, tc.want, 1e-9) {
			t.Errorf("EstimateUSD(1M, %q) = %v, want %v", tc.tier, got, tc.want)
		}
	}

	if got := p.EstimateUSD(0, "frontier"); got != 0 {
		t.Errorf("EstimateUSD(0, frontier) = %v, want 0", got)
	}
	if got := p.EstimateUSD(-100, "frontier"); got != 0 {
		t.Errorf("EstimateUSD(-100, frontier) = %v, want 0", got)
	}
}

func TestSetDefaultPricingUsedByStoreEstimate(t *testing.T) {
	t.Cleanup(func() {
		SetDefaultPricing(nil)
	})

	// Default frontier rate matches baseline $2.50 / 1M.
	SetDefaultPricing(nil)
	if got := estimateUSD(1_000_000); !almostEqual(got, 2.50, 1e-9) {
		t.Fatalf("default estimateUSD(1M) = %v, want 2.50", got)
	}

	custom := &Pricing{
		Tiers: map[string]TierPricing{
			"frontier": {InputUSDPer1M: 5.00},
		},
	}
	SetDefaultPricing(custom)
	if got := estimateUSD(1_000_000); !almostEqual(got, 5.00, 1e-9) {
		t.Fatalf("custom estimateUSD(1M) = %v, want 5.00", got)
	}
}
