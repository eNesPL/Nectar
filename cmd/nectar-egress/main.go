package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nectar-honeypot/nectar/internal/egress"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

const (
	defaultSpoolDir       = "/data/egress_queue"
	defaultFormat         = "generic"
	defaultPollInterval   = 5 * time.Second
	defaultDigestInterval = 24 * time.Hour
	httpTimeout           = 10 * time.Second
	maxDiscordContentLen  = 1900
)

// Config holds runtime configuration for the nectar-egress sidecar.
type Config struct {
	SpoolDir       string
	WebhookURL     string
	AllowedHosts   []string
	Format         string
	TelegramChatID string
	PollInterval   time.Duration
	DBPath         string
	DigestInterval time.Duration
}

// Worker drains the file-based egress spool and optionally sends periodic telemetry digests.
type Worker struct {
	cfg    Config
	spool  *egress.Spool
	client *http.Client
	logger *log.Logger
}

// NewWorker initializes a Worker with strict allowlist enforcement on both requests and redirects.
func NewWorker(cfg Config, spool *egress.Spool, logger *log.Logger) (*Worker, error) {
	if spool == nil {
		return nil, errors.New("spool must not be nil")
	}
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	if cfg.Format == "" {
		cfg.Format = defaultFormat
	}
	switch cfg.Format {
	case "discord", "slack", "telegram", "generic":
	default:
		return nil, fmt.Errorf("unsupported webhook format %q", cfg.Format)
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	allowedCopy := append([]string(nil), cfg.AllowedHosts...)
	client := &http.Client{
		Timeout: httpTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !egress.IsHostAllowed(req.URL.String(), allowedCopy) {
				return fmt.Errorf("redirect target host %q is not in allowed_hosts", req.URL.Host)
			}
			return nil
		},
	}

	return &Worker{
		cfg:    cfg,
		spool:  spool,
		client: client,
		logger: logger,
	}, nil
}

// Run polls the spool and sends periodic digests until ctx is canceled.
func (w *Worker) Run(ctx context.Context) error {
	pollTicker := time.NewTicker(w.cfg.PollInterval)
	defer pollTicker.Stop()

	var digestCh <-chan time.Time
	var digestTicker *time.Ticker
	if w.cfg.DBPath != "" && w.cfg.DigestInterval > 0 {
		digestTicker = time.NewTicker(w.cfg.DigestInterval)
		defer digestTicker.Stop()
		digestCh = digestTicker.C
	}

	// Drain any items already queued on startup.
	w.ProcessOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-pollTicker.C:
			w.ProcessOnce(ctx)
		case <-digestCh:
			if err := w.SendDigest(ctx); err != nil {
				w.logger.Printf("digest error: %v", err)
			}
		}
	}
}

// ProcessOnce drains all currently queued spool files.
// Returns the number of successfully delivered items and the number of skipped/failed items.
func (w *Worker) ProcessOnce(ctx context.Context) (delivered int, failed int) {
	paths, err := w.spool.List()
	if err != nil {
		w.logger.Printf("list spool error: %v", err)
		return 0, 1
	}

	for _, p := range paths {
		if ctx.Err() != nil {
			return delivered, failed
		}
		item, err := w.spool.ReadAndRemove(p)
		if err != nil {
			w.logger.Printf("read spool item %q error: %v", p, err)
			failed++
			continue
		}
		if err := w.DeliverItem(ctx, item); err != nil {
			w.logger.Printf("deliver item %q (kind=%s) failed: %v", item.ID, item.Kind, err)
			failed++
			continue
		}
		delivered++
	}
	return delivered, failed
}

// DeliverItem validates target host against allowed_hosts, formats the payload, and sends HTTP POST.
func (w *Worker) DeliverItem(ctx context.Context, item egress.Item) error {
	targetURL := strings.TrimSpace(item.Target)
	if targetURL == "" {
		targetURL = strings.TrimSpace(w.cfg.WebhookURL)
	}
	if targetURL == "" {
		return errors.New("no target URL configured for egress item")
	}
	if !egress.IsHostAllowed(targetURL, w.cfg.AllowedHosts) {
		return fmt.Errorf("blocked egress to disallowed host in URL %q", targetURL)
	}

	body, err := FormatWebhookPayload(w.cfg.Format, item, w.cfg.TelegramChatID)
	if err != nil {
		return fmt.Errorf("format payload: %w", err)
	}

	return w.postJSON(ctx, targetURL, body)
}

// SendDigest opens the SQLite telemetry store, computes a 24h report, and posts a concise digest.
func (w *Worker) SendDigest(ctx context.Context) error {
	if strings.TrimSpace(w.cfg.DBPath) == "" {
		return errors.New("db path not configured")
	}
	store, err := telemetry.OpenStore(w.cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open telemetry store: %w", err)
	}
	defer store.Close()

	rep, err := store.Report(time.Now().UTC().Add(-24 * time.Hour))
	if err != nil {
		return fmt.Errorf("generate 24h report: %w", err)
	}

	summary := FormatDigestSummary(rep)
	payloadObj := map[string]any{
		"summary": summary,
		"report":  rep,
	}
	raw, err := json.Marshal(payloadObj)
	if err != nil {
		return fmt.Errorf("marshal digest payload: %w", err)
	}

	item := egress.Item{
		ID:        fmt.Sprintf("digest-%d", time.Now().UTC().Unix()),
		CreatedAt: time.Now().UTC(),
		Kind:      egress.KindDigest,
		Target:    w.cfg.WebhookURL,
		Payload:   raw,
	}
	return w.DeliverItem(ctx, item)
}

func (w *Worker) postJSON(ctx context.Context, targetURL string, body []byte) error {
	// Defense-in-depth: re-verify allowlist immediately before creating the request.
	if !egress.IsHostAllowed(targetURL, w.cfg.AllowedHosts) {
		return fmt.Errorf("blocked egress to disallowed host in URL %q", targetURL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nectar-egress/1.0")

	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("http post: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected webhook status: %d %s", resp.StatusCode, resp.Status)
	}
	return nil
}

// FormatWebhookPayload transforms an egress.Item into the wire JSON expected by the configured webhook format.
func FormatWebhookPayload(format string, item egress.Item, telegramChatID string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "discord":
		text := truncateText(renderItemText(item), maxDiscordContentLen)
		return json.Marshal(map[string]string{
			"content": text,
		})
	case "slack":
		return json.Marshal(map[string]string{
			"text": renderItemText(item),
		})
	case "telegram":
		chatID := strings.TrimSpace(telegramChatID)
		if chatID == "" {
			chatID = extractStringField(item.Payload, "chat_id")
		}
		return json.Marshal(map[string]string{
			"chat_id": chatID,
			"text":    renderItemText(item),
		})
	case "", "generic":
		if len(bytes.TrimSpace(item.Payload)) > 0 && json.Valid(item.Payload) {
			return item.Payload, nil
		}
		return json.Marshal(item)
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}
}

// FormatDigestSummary creates a concise human-readable 24h digest string from a telemetry.Report.
func FormatDigestSummary(rep telemetry.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Nectar 24h Digest (%s -> %s)\n",
		rep.Since.UTC().Format("2006-01-02 15:04Z"),
		rep.Until.UTC().Format("2006-01-02 15:04Z"),
	)
	fmt.Fprintf(&b, "Events: %d | Campaigns: %d (cross-proto: %d) | Sessions: %d\n",
		rep.TotalEvents, rep.TotalCampaigns, rep.CrossProtoCampaign, rep.TotalSessions,
	)
	fmt.Fprintf(&b, "Prompts: %d | Uploads: %d | Honey-Creds: %d issued / %d redeemed\n",
		rep.TotalPrompts, rep.TotalUploads, rep.CredsIssued, rep.CredsRedeemed,
	)
	fmt.Fprintf(&b, "Tokens burned (est): o200k=%d, claude=%d, sp=%d (~$%.4f USD)",
		rep.TokensO200k, rep.TokensClaude, rep.TokensSP, rep.EstUSDBurned,
	)
	return b.String()
}

func renderItemText(item egress.Item) string {
	if summary := extractStringField(item.Payload, "summary"); summary != "" {
		return summary
	}
	if text := extractStringField(item.Payload, "text"); text != "" {
		return text
	}
	if content := extractStringField(item.Payload, "content"); content != "" {
		return content
	}

	var b strings.Builder
	kind := item.Kind
	if kind == "" {
		kind = "event"
	}
	fmt.Fprintf(&b, "[Nectar %s] id=%s", kind, item.ID)
	if len(bytes.TrimSpace(item.Payload)) > 0 {
		fmt.Fprintf(&b, "\n%s", string(bytes.TrimSpace(item.Payload)))
	}
	return b.String()
}

func extractStringField(raw json.RawMessage, key string) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	val, ok := obj[key]
	if !ok {
		return ""
	}
	s, ok := val.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func truncateText(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func parseAllowedHosts(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func readSecretFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func main() {
	spoolDir := flag.String("spool", defaultSpoolDir, "path to egress spool directory")
	webhookURLFile := flag.String("webhook-url-file", "", "path to file containing default webhook URL")
	allowedHostsCSV := flag.String("allowed-hosts", "", "comma-separated allowlist of permitted egress hosts")
	format := flag.String("format", defaultFormat, "webhook payload format: discord|slack|telegram|generic")
	telegramChatID := flag.String("telegram-chat-id", os.Getenv("NECTAR_TELEGRAM_CHAT_ID"), "Telegram chat_id for --format=telegram")
	pollInterval := flag.Duration("poll", defaultPollInterval, "spool polling interval")
	dbPath := flag.String("db", "", "optional SQLite telemetry DB path for periodic digest")
	digestInterval := flag.Duration("digest-interval", defaultDigestInterval, "digest interval (0 disables)")
	flag.Parse()

	logger := log.New(os.Stderr, "[nectar-egress] ", log.LstdFlags|log.LUTC)

	webhookURL, err := readSecretFile(*webhookURLFile)
	if err != nil {
		logger.Fatalf("read webhook-url-file: %v", err)
	}

	spool, err := egress.NewSpool(*spoolDir, egress.DefaultMaxFiles)
	if err != nil {
		logger.Fatalf("init spool: %v", err)
	}

	cfg := Config{
		SpoolDir:       *spoolDir,
		WebhookURL:     webhookURL,
		AllowedHosts:   parseAllowedHosts(*allowedHostsCSV),
		Format:         *format,
		TelegramChatID: *telegramChatID,
		PollInterval:   *pollInterval,
		DBPath:         *dbPath,
		DigestInterval: *digestInterval,
	}

	worker, err := NewWorker(cfg, spool, logger)
	if err != nil {
		logger.Fatalf("init worker: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Printf("started (spool=%s, format=%s, allowed_hosts=%d, poll=%s, digest=%s)",
		cfg.SpoolDir, cfg.Format, len(cfg.AllowedHosts), cfg.PollInterval, cfg.DigestInterval)

	if err := worker.Run(ctx); err != nil {
		logger.Fatalf("worker exited with error: %v", err)
	}
	logger.Printf("shutting down gracefully")
}
