package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nectar-honeypot/nectar/internal/app"
	"github.com/nectar-honeypot/nectar/internal/classify"
	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/db/elasticsearch"
	"github.com/nectar-honeypot/nectar/internal/db/mongodb"
	"github.com/nectar-honeypot/nectar/internal/db/mssql"
	"github.com/nectar-honeypot/nectar/internal/db/mysql"
	"github.com/nectar-honeypot/nectar/internal/db/postgres"
	"github.com/nectar-honeypot/nectar/internal/db/redis"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
	"github.com/nectar-honeypot/nectar/internal/identity"
	"github.com/nectar-honeypot/nectar/internal/limits"
	"github.com/nectar-honeypot/nectar/internal/proto/adb"
	dnsproto "github.com/nectar-honeypot/nectar/internal/proto/dns"
	"github.com/nectar-honeypot/nectar/internal/proto/docker"
	"github.com/nectar-honeypot/nectar/internal/proto/ftp"
	"github.com/nectar-honeypot/nectar/internal/proto/heralding"
	"github.com/nectar-honeypot/nectar/internal/proto/honeytrap"
	httpproto "github.com/nectar-honeypot/nectar/internal/proto/http"
	"github.com/nectar-honeypot/nectar/internal/proto/ics"
	"github.com/nectar-honeypot/nectar/internal/proto/k8s"
	"github.com/nectar-honeypot/nectar/internal/proto/mcp"
	"github.com/nectar-honeypot/nectar/internal/proto/ollama"
	"github.com/nectar-honeypot/nectar/internal/proto/openai"
	"github.com/nectar-honeypot/nectar/internal/proto/smtp"
	sshproto "github.com/nectar-honeypot/nectar/internal/proto/ssh"
	"github.com/nectar-honeypot/nectar/internal/proto/telnet"
	"github.com/nectar-honeypot/nectar/internal/proto/vault"
	"github.com/nectar-honeypot/nectar/internal/tarpit"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
	"github.com/nectar-honeypot/nectar/internal/ui"
)

const shutdownTimeout = 10 * time.Second

func loadOptionalPricing(cfgPath string, log *slog.Logger) {
	var candidates []string
	if cfgPath != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(cfgPath), "pricing.yaml"))
	}
	candidates = append(candidates, "pricing.yaml")

	seen := make(map[string]struct{}, len(candidates))
	for _, cand := range candidates {
		clean := filepath.Clean(cand)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}

		if _, err := os.Stat(clean); err != nil {
			continue
		}
		p, err := telemetry.LoadPricing(clean)
		if err != nil {
			log.Warn("failed to load pricing.yaml; using built-in defaults", "path", clean, "err", err)
			return
		}
		telemetry.SetDefaultPricing(p)
		log.Info("loaded token pricing table",
			"path", clean,
			"pricing_version", p.PricingVersion,
			"tiers", len(p.Tiers),
		)
		return
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.yaml")
	regenIdentity := fs.Bool("regen-identity", false, "regenerate persistent persona identity")
	if err := fs.Parse(args); err != nil {
		return err
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	var (
		cfg *config.Config
		err error
	)
	trimmedPath := strings.TrimSpace(*cfgPath)
	if trimmedPath == "" {
		log.Warn("no --config flag provided; using default development configuration")
		cfg = config.Default()
		if err = config.Validate(cfg); err != nil {
			return fmt.Errorf("validate default config: %w", err)
		}
	} else {
		cfg, err = config.Load(trimmedPath)
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
	}

	loadOptionalPricing(trimmedPath, log)

	for _, w := range config.Warnings(cfg) {
		log.Warn(w, "persona", cfg.Persona)
	}

	curSecret, prevSecret, generated, err := config.LoadOrCreateSecrets(cfg)
	if err != nil {
		return fmt.Errorf("load secrets: %w", err)
	}
	if generated {
		log.Warn("generated new server secret file; keep it private and backed up",
			"path", filepath.Join(cfg.DataDir, "secret"))
	}

	ident, err := identity.LoadOrCreate(cfg.DataDir, cfg.Persona, *regenIdentity)
	if err != nil {
		return fmt.Errorf("load identity: %w", err)
	}
	log.Info("identity ready",
		"persona", ident.Persona,
		"hostname", ident.Hostname,
		"domain", ident.Domain,
		"vfs_profile", ident.VFSProfile,
	)

	seeder := core.NewSeeder(curSecret, prevSecret)
	engine, err := core.NewEngine(seeder)
	if err != nil {
		return fmt.Errorf("init core engine: %w", err)
	}

	dbPath := filepath.Join(cfg.DataDir, "nectar.db")
	store, err := telemetry.OpenStore(dbPath)
	if err != nil {
		return fmt.Errorf("open telemetry store %q: %w", dbPath, err)
	}
	defer func() {
		if cerr := store.Close(); cerr != nil {
			log.Error("failed to close telemetry store", "err", cerr)
		}
	}()

	var vlPusher *telemetry.VictoriaLogsPusher
	if vlURL := strings.TrimSpace(cfg.Telemetry.VictoriaLogsURL); vlURL != "" {
		vlPusher = telemetry.NewVictoriaLogsPusher(vlURL)
		log.Info("victorialogs forwarding enabled", "url", vlURL)
	}

	ring := telemetry.NewRing(cfg.Telemetry.RingSize, func(batch []telemetry.Event) {
		if werr := store.WriteBatch(batch); werr != nil {
			log.Error("failed to write telemetry batch to sqlite", "err", werr, "count", len(batch))
		}
		if vlPusher != nil {
			if perr := vlPusher.Push(batch); perr != nil {
				log.Warn("failed to push telemetry batch to victorialogs", "err", perr, "count", len(batch))
			}
		}
	})

	ringCtx, cancelRing := context.WithCancel(context.Background())
	ringDone := make(chan struct{})
	go func() {
		defer close(ringDone)
		ring.Run(ringCtx)
	}()

	retCtx, cancelRet := context.WithCancel(context.Background())
	retDone := make(chan struct{})
	go func() {
		defer close(retDone)
		store.RunRetention(retCtx, telemetry.RetentionConfig{
			RetentionDays:      cfg.Retention.RetentionDays,
			MaxDBSizeMB:        cfg.Retention.MaxDBSizeMB,
			IPLogRetentionDays: cfg.Privacy.IPLogRetentionDays,
		})
	}()

	creds := honeycreds.New(seeder, ring, store)
	lim := limits.New(limits.Config{
		MaxConnPerIP:       cfg.Limits.MaxConnPerIP,
		MaxConnPerSubnet24: cfg.Limits.MaxConnPerSubnet24,
		GlobalMaxConn:      cfg.Limits.GlobalMaxConn,
		MaxLongStreams:     cfg.Limits.MaxLongStreams,
	})
	tp := tarpit.NewController()
	tracker := classify.NewTracker()

	telemetry.SetBuildInfo(Version, cfg.Persona)

	deps := &app.Deps{
		Cfg:      cfg,
		Identity: ident,
		Seeder:   seeder,
		Gen:      engine,
		Sink:     ring,
		Store:    store,
		Creds:    creds,
		Limits:   lim,
		Tarpit:   tp,
		Tracker:  tracker,
		Log:      log,
	}

	modules := buildModules(deps, log)
	if len(modules) == 0 {
		cancelRet()
		<-retDone
		cancelRing()
		<-ringDone
		return fmt.Errorf("no modules enabled")
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	modCtx, cancelMods := context.WithCancel(sigCtx)
	defer cancelMods()

	type modResult struct {
		name string
		err  error
	}
	resCh := make(chan modResult, len(modules))
	var wg sync.WaitGroup

	for _, m := range modules {
		mod := m
		wg.Add(1)
		log.Info("starting module", "module", mod.Name())
		go func() {
			defer wg.Done()
			merr := mod.Start(modCtx)
			if merr != nil && !errors.Is(merr, context.Canceled) {
				resCh <- modResult{name: mod.Name(), err: merr}
			}
		}()
	}

	var firstErr error
	select {
	case <-sigCtx.Done():
		log.Info("shutdown signal received; stopping modules")
	case res := <-resCh:
		if res.err != nil {
			log.Error("module exited with error; initiating shutdown", "module", res.name, "err", res.err)
			firstErr = fmt.Errorf("module %s: %w", res.name, res.err)
		}
	}

	cancelMods()

	modsDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(modsDone)
	}()

	shutdownDeadline := time.Now().Add(shutdownTimeout)
	select {
	case <-modsDone:
		log.Info("all modules stopped cleanly")
	case <-time.After(time.Until(shutdownDeadline)):
		log.Warn("timed out waiting for modules to stop", "timeout", shutdownTimeout.String())
	}

	cancelRet()
	if rem := time.Until(shutdownDeadline); rem > 0 {
		select {
		case <-retDone:
		case <-time.After(rem):
			log.Warn("timed out waiting for retention goroutine")
		}
	}

	cancelRing()
	rem := time.Until(shutdownDeadline)
	if rem < 2*time.Second {
		rem = 2 * time.Second
	}
	select {
	case <-ringDone:
		log.Info("telemetry ring flushed", "dropped", ring.Dropped())
	case <-time.After(rem):
		log.Warn("timed out waiting for telemetry ring flush", "dropped", ring.Dropped())
	}

	return firstErr
}

func buildModules(deps *app.Deps, log *slog.Logger) []app.Module {
	cfg := deps.Cfg
	names := make([]string, 0, len(cfg.Modules))
	for name := range cfg.Modules {
		names = append(names, name)
	}
	sort.Strings(names)

	var mods []app.Module
	for _, name := range names {
		mc := cfg.Modules[name]
		if !mc.Enabled {
			continue
		}
		switch name {
		// Core web / AI / shell / cache modules (7)
		case "http":
			mods = append(mods, httpproto.New(deps, mc))
		case "mcp":
			mods = append(mods, mcp.New(deps, mc))
		case "ollama":
			mods = append(mods, ollama.New(deps, mc))
		case "openai":
			mods = append(mods, openai.New(deps, mc))
		case "ssh":
			mods = append(mods, sshproto.New(deps, mc))
		case "redis":
			mods = append(mods, redis.New(deps, mc))
		case "ui":
			// Handled explicitly below so UI is enabled by default unless explicitly disabled.
			continue

		// Database emulators (5)
		case "postgres":
			mods = append(mods, postgres.New(deps, mc))
		case "mysql":
			mods = append(mods, mysql.New(deps, mc))
		case "mongodb":
			mods = append(mods, mongodb.New(deps, mc))
		case "elasticsearch":
			mods = append(mods, elasticsearch.New(deps, mc))
		case "mssql":
			mods = append(mods, mssql.New(deps, mc))

		// Cloud / Infrastructure APIs (3)
		case "k8s":
			mods = append(mods, k8s.New(deps, mc))
		case "vault":
			mods = append(mods, vault.New(deps, mc))
		case "docker":
			mods = append(mods, docker.New(deps, mc))

		// Network / IoT / DNS / ICS / Catch-All (8)
		case "telnet":
			mods = append(mods, telnet.New(deps, mc))
		case "adb":
			mods = append(mods, adb.New(deps, mc))
		case "ftp":
			mods = append(mods, ftp.New(deps, mc))
		case "smtp":
			mods = append(mods, smtp.New(deps, mc))
		case "dns":
			mods = append(mods, dnsproto.New(deps, mc))
		case "ics":
			mods = append(mods, ics.New(deps, mc))
		case "heralding":
			mods = append(mods, heralding.New(deps, mc))
		case "tcp_sink":
			mods = append(mods, honeytrap.New(deps, mc))

		default:
			log.Warn("unknown module", "module", name)
		}
	}

	uiCfg, explicitUI := cfg.Modules["ui"]
	if !explicitUI {
		uiCfg = config.ModuleConfig{Enabled: true, Bind: cfg.UI.Bind}
	}
	if uiCfg.Enabled {
		if strings.TrimSpace(uiCfg.Bind) == "" {
			uiCfg.Bind = cfg.UI.Bind
		}
		mods = append(mods, ui.New(deps, uiCfg))
	} else {
		log.Info("nano web ui explicitly disabled via modules.ui.enabled=false")
	}

	return mods
}
