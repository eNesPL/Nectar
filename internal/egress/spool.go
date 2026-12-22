package egress

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxFiles = 4096

	KindWebhook   = "webhook"
	KindIOCExport = "ioc_export"
	KindDigest    = "digest"
)

// ErrSpoolFull is returned when the spool directory has reached its configured maxFiles limit.
var ErrSpoolFull = errors.New("egress spool is full")

// Item is a queued egress job written by nectar-core and consumed by nectar-egress.
type Item struct {
	ID        string          `json:"id"`
	CreatedAt time.Time       `json:"created_at"`
	Kind      string          `json:"kind"` // webhook | ioc_export | digest
	Target    string          `json:"target,omitempty"`
	Payload   json.RawMessage `json:"payload"`
}

// Spool is a bounded, atomic file-based queue between nectar-core and nectar-egress.
// It performs zero network I/O.
type Spool struct {
	dir      string
	maxFiles int
	mu       sync.Mutex
}

// NewSpool creates (if needed) and returns a Spool rooted at dir.
// If maxFiles <= 0, DefaultMaxFiles (4096) is used.
func NewSpool(dir string, maxFiles int) (*Spool, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("spool dir must not be empty")
	}
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}
	if err := os.MkdirAll(cleanDir, 0o750); err != nil {
		return nil, fmt.Errorf("create spool dir %q: %w", cleanDir, err)
	}
	return &Spool{
		dir:      filepath.Clean(cleanDir),
		maxFiles: maxFiles,
	}, nil
}

// Enqueue atomically writes an Item into the spool directory using temp-file + rename.
// If the spool already contains maxFiles queued items, it drops the item and returns ErrSpoolFull.
func (s *Spool) Enqueue(item Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.listUnlocked()
	if err != nil {
		return err
	}
	if len(existing) >= s.maxFiles {
		return ErrSpoolFull
	}

	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now().UTC()
	}
	if strings.TrimSpace(item.ID) == "" {
		item.ID = newItemID(item.CreatedAt)
	}

	data, err := json.Marshal(item)
	if err != nil {
		return fmt.Errorf("marshal egress item: %w", err)
	}

	tmp, err := os.CreateTemp(s.dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp spool file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp spool file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp spool file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp spool file: %w", err)
	}

	filename := fmt.Sprintf("%020d-%s.json", item.CreatedAt.UTC().UnixNano(), sanitizeFilenamePart(item.ID))
	finalPath := filepath.Join(s.dir, filename)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return fmt.Errorf("rename spool file: %w", err)
	}
	cleanup = false
	return nil
}

// List returns the sorted full paths of all queued .json files in the spool.
func (s *Spool) List() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listUnlocked()
}

func (s *Spool) listUnlocked() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("read spool dir %q: %w", s.dir, err)
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".tmp-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		paths = append(paths, filepath.Join(s.dir, name))
	}
	sort.Strings(paths)
	return paths, nil
}

// ReadAndRemove reads and decodes the queued Item at path and removes the file from the spool.
func (s *Spool) ReadAndRemove(path string) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cleanPath := filepath.Clean(path)
	if filepath.Dir(cleanPath) != s.dir {
		return Item{}, fmt.Errorf("path %q is outside spool dir %q", path, s.dir)
	}

	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return Item{}, fmt.Errorf("read spool file %q: %w", cleanPath, err)
	}
	if err := os.Remove(cleanPath); err != nil {
		return Item{}, fmt.Errorf("remove spool file %q: %w", cleanPath, err)
	}

	var item Item
	if err := json.Unmarshal(data, &item); err != nil {
		return Item{}, fmt.Errorf("unmarshal spool file %q: %w", cleanPath, err)
	}
	return item, nil
}

func newItemID(ts time.Time) string {
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%d-%s", ts.UTC().UnixNano(), hex.EncodeToString(rnd[:]))
}

func sanitizeFilenamePart(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := b.String()
	if res == "" {
		return "item"
	}
	if len(res) > 64 {
		return res[:64]
	}
	return res
}
