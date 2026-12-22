package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const defaultVictoriaTimeout = 2 * time.Second

// VictoriaLogsPusher optionally ships event batches as NDJSON to VictoriaLogs.
// When constructed with an empty URL, Push is a no-op.
type VictoriaLogsPusher struct {
	endpoint string
	client   *http.Client
}

// NewVictoriaLogsPusher creates a pusher targeting <url>/insert/jsonline with a 2s timeout.
func NewVictoriaLogsPusher(url string) *VictoriaLogsPusher {
	trimmed := strings.TrimRight(strings.TrimSpace(url), "/")
	endpoint := ""
	if trimmed != "" {
		endpoint = trimmed + "/insert/jsonline"
	}
	return &VictoriaLogsPusher{
		endpoint: endpoint,
		client: &http.Client{
			Timeout: defaultVictoriaTimeout,
		},
	}
}

// SetClient replaces the HTTP client used for pushing logs.
func (p *VictoriaLogsPusher) SetClient(c *http.Client) {
	if p == nil || c == nil {
		return
	}
	p.client = c
}

// Push sends a batch of events as NDJSON to VictoriaLogs.
func (p *VictoriaLogsPusher) Push(batch []Event) error {
	if p == nil || p.endpoint == "" || len(batch) == 0 {
		return nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, ev := range batch {
		if err := enc.Encode(ev); err != nil {
			return fmt.Errorf("encode event: %w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultVictoriaTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, &buf)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-ndjson")

	client := p.client
	if client == nil {
		client = &http.Client{Timeout: defaultVictoriaTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("push to victorialogs: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("victorialogs returned status %d", resp.StatusCode)
	}
	return nil
}
