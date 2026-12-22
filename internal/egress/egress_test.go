package egress

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSpool_EnqueueListReadAndRemove(t *testing.T) {
	dir := t.TempDir()
	spool, err := NewSpool(dir, 10)
	if err != nil {
		t.Fatalf("NewSpool error: %v", err)
	}

	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	item1 := Item{
		ID:        "evt-1",
		CreatedAt: t0,
		Kind:      KindWebhook,
		Target:    "https://hooks.example.com/a",
		Payload:   json.RawMessage(`{"summary":"first"}`),
	}
	item2 := Item{
		ID:        "evt-2",
		CreatedAt: t0.Add(time.Second),
		Kind:      KindIOCExport,
		Target:    "https://hooks.example.com/b",
		Payload:   json.RawMessage(`{"summary":"second"}`),
	}

	if err := spool.Enqueue(item1); err != nil {
		t.Fatalf("Enqueue item1: %v", err)
	}
	if err := spool.Enqueue(item2); err != nil {
		t.Fatalf("Enqueue item2: %v", err)
	}

	paths, err := spool.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 queued files, got %d", len(paths))
	}

	got1, err := spool.ReadAndRemove(paths[0])
	if err != nil {
		t.Fatalf("ReadAndRemove first: %v", err)
	}
	if got1.ID != "evt-1" || got1.Kind != KindWebhook || got1.Target != item1.Target {
		t.Errorf("unexpected item1: %+v", got1)
	}

	got2, err := spool.ReadAndRemove(paths[1])
	if err != nil {
		t.Fatalf("ReadAndRemove second: %v", err)
	}
	if got2.ID != "evt-2" || got2.Kind != KindIOCExport {
		t.Errorf("unexpected item2: %+v", got2)
	}

	remaining, err := spool.List()
	if err != nil {
		t.Fatalf("List after drain: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected empty spool after ReadAndRemove, got %d", len(remaining))
	}
}

func TestSpool_DropOnFull(t *testing.T) {
	dir := t.TempDir()
	spool, err := NewSpool(dir, 2)
	if err != nil {
		t.Fatalf("NewSpool error: %v", err)
	}

	for i := 0; i < 2; i++ {
		if err := spool.Enqueue(Item{
			Kind:    KindWebhook,
			Payload: json.RawMessage(`{"ok":true}`),
		}); err != nil {
			t.Fatalf("Enqueue %d failed unexpectedly: %v", i, err)
		}
	}

	err = spool.Enqueue(Item{
		Kind:    KindWebhook,
		Payload: json.RawMessage(`{"overflow":true}`),
	})
	if !errors.Is(err, ErrSpoolFull) {
		t.Fatalf("expected ErrSpoolFull when exceeding maxFiles, got %v", err)
	}

	paths, err := spool.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected exactly 2 files in spool, got %d", len(paths))
	}
}

func TestSpool_ReadAndRemoveRejectsOutsidePath(t *testing.T) {
	dir := t.TempDir()
	spool, err := NewSpool(dir, 5)
	if err != nil {
		t.Fatalf("NewSpool error: %v", err)
	}

	outside := filepath.Join(filepath.Dir(dir), "outside.json")
	if _, err := spool.ReadAndRemove(outside); err == nil {
		t.Fatalf("expected error for path outside spool dir")
	}
}

func TestIsHostAllowed(t *testing.T) {
	allow := []string{
		"discord.com",
		"hooks.slack.com",
		"127.0.0.1:8080",
		"api.telegram.org:443",
	}

	cases := []struct {
		url  string
		want bool
	}{
		{"https://discord.com/api/webhooks/123/abc", true},
		{"HTTPS://DISCORD.COM/api/webhooks/123/abc", true},
		{"https://hooks.slack.com/services/T00/B00/XXX", true},
		{"http://127.0.0.1:8080/hook", true},
		{"https://api.telegram.org/bot123/sendMessage", true},

		// Rejected: wrong host, suffix/prefix tricks, wrong port, wrong scheme, userinfo, invalid URL
		{"https://evil.com/hook", false},
		{"https://evil-discord.com/api/webhooks/123", false},
		{"https://discord.com.evil.com/api/webhooks/123", false},
		{"http://127.0.0.1:9090/hook", false},
		{"ftp://discord.com/file", false},
		{"file:///etc/passwd", false},
		{"https://discord.com@evil.com/hook", false},
		{"", false},
		{"://broken", false},
	}

	for _, tc := range cases {
		if got := IsHostAllowed(tc.url, allow); got != tc.want {
			t.Errorf("IsHostAllowed(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}

	if IsHostAllowed("https://discord.com/api", nil) {
		t.Errorf("expected false when allowedHosts is empty")
	}
	if IsHostAllowed("https://discord.com/api", []string{"https://discord.com/path"}) {
		t.Errorf("expected false when allowlist entry contains scheme/path")
	}
}
