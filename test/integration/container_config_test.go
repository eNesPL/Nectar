package integration

import (
	"path/filepath"
	"testing"

	"github.com/nectar-honeypot/nectar/internal/config"
)

func TestContainerConfigValid(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "config.container.yaml")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load(%q) failed: %v", path, err)
	}
	if warnings := config.Warnings(cfg); len(warnings) > 0 {
		t.Fatalf("unexpected persona warnings for %q: %v", path, warnings)
	}
}
