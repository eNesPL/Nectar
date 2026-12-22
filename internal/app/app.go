package app

import (
	"context"
	"log/slog"

	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/tarpit"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

// Deps holds shared runtime dependencies injected into all protocol modules.
type Deps struct {
	Cfg      *config.Config
	Identity *identity.Identity
	Seeder   *core.Seeder
	Gen      core.Generator
	Sink     telemetry.Sink
	Store    *telemetry.Store
	Creds    *honeycreds.Manager
	Limits   *limits.Limiter
	Tarpit   *tarpit.Controller
	Tracker  *classify.Tracker
	Log      *slog.Logger
}

// Module is implemented by every protocol listener or service.
// Start must block until ctx is cancelled (or a fatal listener error occurs).
type Module interface {
	Name() string
	Start(ctx context.Context) error
}
