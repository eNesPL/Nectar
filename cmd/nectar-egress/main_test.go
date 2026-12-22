package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/egress"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

func TestWorker_AllowlistAndSpoolDelivery(t *testing.T) {
	var (
		mu       sync.Mutex
		received [][]byte
	)
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, body)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer allowedSrv.Close()

	var blockedHits int
	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		blockedHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer blockedSrv.Close()

	allowedURL, err := url.Parse(allowedSrv.URL)
	if err != nil {
		t.Fatalf("parse allowedSrv URL: %v", err)
	}

	spool, err := egress.NewSpool(t.TempDir(), 32)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}

	// Enqueue one allowed item and one disallowed item (different port -> not in allowedHosts).
	if err := spool.Enqueue(egress.Item{
		ID:      "allowed-1",
		Kind:    egress.KindWebhook,
		Target:  allowedSrv.URL + "/webhook",
		Payload: json.RawMessage(`{"summary":"Honey-cred redeemed on SSH"}`),
	}); err != nil {
		t.Fatalf("Enqueue allowed: %v", err)
	}
	if err := spool.Enqueue(egress.Item{
		ID:      "blocked-1",
		Kind:    egress.KindWebhook,
		Target:  blockedSrv.URL + "/webhook",
		Payload: json.RawMessage(`{"summary":"Should never be sent"}`),
	}); err != nil {
		t.Fatalf("Enqueue blocked: %v", err)
	}

	worker, err := NewWorker(Config{
		SpoolDir:     t.TempDir(),
		AllowedHosts: []string{allowedURL.Host},
		Format:       "discord",
		PollInterval: time.Second,
	}, spool, nil)
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	delivered, failed := worker.ProcessOnce(context.Background())
	if delivered != 1 || failed != 1 {
		t.Fatalf("ProcessOnce() = (delivered=%d, failed=%d), want (1, 1)", delivered, failed)
	}

	mu.Lock()
	defer mu.Unlock()
	if blockedHits != 0 {
		t.Fatalf("disallowed host was contacted %d times, want 0", blockedHits)
	}
	if len(received) != 1 {
		t.Fatalf("expected 1 webhook delivery, got %d", len(received))
	}

	var discordMsg struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(received[0], &discordMsg); err != nil {
		t.Fatalf("unmarshal discord payload: %v", err)
	}
	if discordMsg.Content != "Honey-cred redeemed on SSH" {
		t.Errorf("unexpected discord content: %q", discordMsg.Content)
	}
}

func TestWorker_SendDigest(t *testing.T) {
	var (
		mu       sync.Mutex
		received []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv URL: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "nectar.db")
	store, err := telemetry.OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if err := store.WriteBatch([]telemetry.Event{
		{
			TS:            time.Now().UTC(),
			SchemaVersion: telemetry.SchemaVersion,
			Type:          "request",
			CampaignID:    "camp-digest-1",
			Protocol:      "ssh",
			ActorClass:    "autonomous_ai_agent",
			Tokens: core.TokenCounts{
				O200k:  12345,
				Claude: 11000,
				SP:     13000,
			},
		},
	}); err != nil {
		_ = store.Close()
		t.Fatalf("WriteBatch: %v", err)
	}
	_ = store.Close()

	spool, err := egress.NewSpool(t.TempDir(), 16)
	if err != nil {
		t.Fatalf("NewSpool: %v", err)
	}

	worker, err := NewWorker(Config{
		WebhookURL:     srv.URL + "/slack",
		AllowedHosts:   []string{srvURL.Host},
		Format:         "slack",
		DBPath:         dbPath,
		DigestInterval: 24 * time.Hour,
	}, spool, nil)
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	if err := worker.SendDigest(context.Background()); err != nil {
		t.Fatalf("SendDigest error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) == 0 {
		t.Fatalf("expected digest POST payload, got empty")
	}

	var slackMsg struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(received, &slackMsg); err != nil {
		t.Fatalf("unmarshal slack digest: %v", err)
	}
	if !strings.Contains(slackMsg.Text, "Nectar 24h Digest") {
		t.Errorf("digest missing header: %q", slackMsg.Text)
	}
	if !strings.Contains(slackMsg.Text, "Events: 1") {
		t.Errorf("digest missing event count: %q", slackMsg.Text)
	}
	if !strings.Contains(slackMsg.Text, "o200k=12345") {
		t.Errorf("digest missing token count: %q", slackMsg.Text)
	}
}

func TestFormatWebhookPayload_TelegramAndGeneric(t *testing.T) {
	item := egress.Item{
		ID:      "tg-1",
		Kind:    egress.KindWebhook,
		Payload: json.RawMessage(`{"summary":"Alert from Nectar","severity":"high"}`),
	}

	tgRaw, err := FormatWebhookPayload("telegram", item, "-100123456")
	if err != nil {
		t.Fatalf("FormatWebhookPayload telegram: %v", err)
	}
	var tg struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}
	if err := json.Unmarshal(tgRaw, &tg); err != nil {
		t.Fatalf("unmarshal telegram: %v", err)
	}
	if tg.ChatID != "-100123456" || tg.Text != "Alert from Nectar" {
		t.Errorf("unexpected telegram payload: %+v", tg)
	}

	genRaw, err := FormatWebhookPayload("generic", item, "")
	if err != nil {
		t.Fatalf("FormatWebhookPayload generic: %v", err)
	}
	if string(genRaw) != string(item.Payload) {
		t.Errorf("generic payload = %s, want %s", string(genRaw), string(item.Payload))
	}
}
