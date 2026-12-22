package telemetry

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// TierPricing holds estimated USD-per-1M-tokens rates for a model tier.
type TierPricing struct {
	Label           string   `yaml:"label"`
	Description     string   `yaml:"description"`
	ReferenceModels []string `yaml:"reference_models"`
	InputUSDPer1M   float64  `yaml:"input_usd_per_1m"`
	OutputUSDPer1M  float64  `yaml:"output_usd_per_1m"`
	BlendedUSDPer1M float64  `yaml:"blended_usd_per_1m"`
	Estimated       bool     `yaml:"estimated"`
	Source          string   `yaml:"source"`
}

// TokenizerInfo describes a tokenizer entry in pricing.yaml.
type TokenizerInfo struct {
	Method    string `yaml:"method"`
	Accuracy  string `yaml:"accuracy"`
	Estimated bool   `yaml:"estimated"`
}

// Pricing represents the versioned LLM token pricing table loaded from pricing.yaml.
type Pricing struct {
	SchemaVersion  int                      `yaml:"schema_version"`
	PricingVersion string                   `yaml:"pricing_version"`
	UpdatedAt      string                   `yaml:"updated_at"`
	Currency       string                   `yaml:"currency"`
	Unit           string                   `yaml:"unit"`
	Estimated      bool                     `yaml:"estimated"`
	Notes          string                   `yaml:"notes"`
	Tiers          map[string]TierPricing   `yaml:"tiers"`
	Tokenizers     map[string]TokenizerInfo `yaml:"tokenizers"`
}

var (
	defaultPricingMu sync.RWMutex
	activePricing    = DefaultPricing()
)

// DefaultPricing returns safe fallback token pricing matching the baseline
// $2.50 / 1M o200k input tokens rate for the frontier tier.
func DefaultPricing() *Pricing {
	return &Pricing{
		SchemaVersion:  1,
		PricingVersion: "default",
		Currency:       "USD",
		Unit:           "per_1m_tokens",
		Estimated:      true,
		Tiers: map[string]TierPricing{
			"mini": {
				Label:           "Mini / Fast Tier",
				InputUSDPer1M:   0.15,
				OutputUSDPer1M:  0.60,
				BlendedUSDPer1M: 0.25,
				Estimated:       true,
			},
			"frontier": {
				Label:           "Frontier Tier",
				InputUSDPer1M:   defaultUSDPerMillionO200k,
				OutputUSDPer1M:  10.00,
				BlendedUSDPer1M: 3.50,
				Estimated:       true,
			},
			"reasoning": {
				Label:           "Reasoning Tier",
				InputUSDPer1M:   10.00,
				OutputUSDPer1M:  40.00,
				BlendedUSDPer1M: 15.00,
				Estimated:       true,
			},
		},
	}
}

// LoadPricing parses a pricing.yaml file from disk.
func LoadPricing(path string) (*Pricing, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read pricing %q: %w", path, err)
	}
	var p Pricing
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse pricing %q: %w", path, err)
	}
	if len(p.Tiers) == 0 {
		return nil, fmt.Errorf("pricing %q defines no tiers", path)
	}
	normalized := make(map[string]TierPricing, len(p.Tiers))
	for k, v := range p.Tiers {
		normalized[strings.ToLower(strings.TrimSpace(k))] = v
	}
	p.Tiers = normalized
	return &p, nil
}

// SetDefaultPricing updates the process-wide pricing table in a thread-safe manner.
// Passing nil restores DefaultPricing().
func SetDefaultPricing(p *Pricing) {
	if p == nil {
		p = DefaultPricing()
	}
	defaultPricingMu.Lock()
	activePricing = p
	defaultPricingMu.Unlock()
}

// CurrentPricing returns the active process-wide pricing table.
func CurrentPricing() *Pricing {
	defaultPricingMu.RLock()
	p := activePricing
	defaultPricingMu.RUnlock()
	if p == nil {
		return DefaultPricing()
	}
	return p
}

// EstimateUSD estimates the USD cost of burning tokensO200k input tokens for the given tier.
// Unknown or empty tiers fall back to "frontier" (and ultimately $2.50 / 1M tokens).
func (p *Pricing) EstimateUSD(tokensO200k int64, tier string) float64 {
	if tokensO200k <= 0 {
		return 0
	}
	if p == nil {
		p = DefaultPricing()
	}
	rate := p.ratePer1M(tier)
	return float64(tokensO200k) * (rate / 1_000_000.0)
}

func (p *Pricing) ratePer1M(tier string) float64 {
	key := strings.ToLower(strings.TrimSpace(tier))
	if key == "" {
		key = "frontier"
	}
	if tp, ok := p.Tiers[key]; ok {
		if tp.InputUSDPer1M > 0 {
			return tp.InputUSDPer1M
		}
		if tp.BlendedUSDPer1M > 0 {
			return tp.BlendedUSDPer1M
		}
	}
	if key != "frontier" {
		if tp, ok := p.Tiers["frontier"]; ok {
			if tp.InputUSDPer1M > 0 {
				return tp.InputUSDPer1M
			}
			if tp.BlendedUSDPer1M > 0 {
				return tp.BlendedUSDPer1M
			}
		}
	}
	return defaultUSDPerMillionO200k
}
