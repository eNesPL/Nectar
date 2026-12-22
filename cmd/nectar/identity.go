package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/identity"
)

func runIdentity(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: nectar identity show|regen [--config path]")
	}

	action := args[0]
	if action != "show" && action != "regen" {
		return fmt.Errorf("unknown identity subcommand %q (expected show or regen)", action)
	}

	fs := flag.NewFlagSet("identity "+action, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional path to config.yaml")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	var (
		cfg *config.Config
		err error
	)
	if trimmed := strings.TrimSpace(*cfgPath); trimmed == "" {
		cfg = config.Default()
		if err = config.Validate(cfg); err != nil {
			return fmt.Errorf("validate default config: %w", err)
		}
	} else {
		cfg, err = config.Load(trimmed)
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
	}

	switch action {
	case "show":
		metaPath := filepath.Join(cfg.DataDir, "identity", "identity.json")
		if _, statErr := os.Stat(metaPath); errors.Is(statErr, os.ErrNotExist) {
			fmt.Fprintf(os.Stdout, "no identity found at %s (run 'nectar identity regen' or 'nectar serve' to generate one)\n", metaPath)
			return nil
		} else if statErr != nil {
			return fmt.Errorf("stat identity %q: %w", metaPath, statErr)
		}

		ident, err := identity.LoadOrCreate(cfg.DataDir, cfg.Persona, false)
		if err != nil {
			return fmt.Errorf("load identity: %w", err)
		}
		printIdentity(os.Stdout, ident)
		return nil

	case "regen":
		ident, err := identity.LoadOrCreate(cfg.DataDir, cfg.Persona, true)
		if err != nil {
			return fmt.Errorf("regenerate identity: %w", err)
		}
		fmt.Fprintln(os.Stdout, "regenerated persona identity:")
		printIdentity(os.Stdout, ident)
		return nil
	}

	return nil
}

func printIdentity(w io.Writer, ident *identity.Identity) {
	fmt.Fprintf(w, "persona:            %s\n", ident.Persona)
	fmt.Fprintf(w, "hostname:           %s\n", ident.Hostname)
	fmt.Fprintf(w, "domain:             %s\n", ident.Domain)
	fmt.Fprintf(w, "uname:              %s\n", ident.Uname)
	fmt.Fprintf(w, "ssh_server_version: %s\n", ident.SSHServerVersion)
	fmt.Fprintf(w, "nginx_version:      %s\n", ident.NginxVersion)
	fmt.Fprintf(w, "vfs_profile:        %s\n", ident.VFSProfile)
	fmt.Fprintf(w, "boot_time:          %s\n", ident.BootTime.UTC().Format(time.RFC3339))

	fmt.Fprintln(w, "ssh_host_keys:")
	if len(ident.SSHSigners) == 0 {
		fmt.Fprintln(w, "  (none)")
	} else {
		for _, signer := range ident.SSHSigners {
			pub := signer.PublicKey()
			fmt.Fprintf(w, "  - %s %s\n", pub.Type(), ssh.FingerprintSHA256(pub))
		}
	}

	fmt.Fprintln(w, "tls_cert:")
	if len(ident.TLSCert.Certificate) == 0 {
		fmt.Fprintln(w, "  (none)")
		return
	}
	leaf, err := x509.ParseCertificate(ident.TLSCert.Certificate[0])
	if err != nil {
		fmt.Fprintf(w, "  (parse error: %v)\n", err)
		return
	}
	fmt.Fprintf(w, "  cn:         %s\n", leaf.Subject.CommonName)
	fmt.Fprintf(w, "  san:        %s\n", strings.Join(leaf.DNSNames, ", "))
	fmt.Fprintf(w, "  not_before: %s\n", leaf.NotBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "  not_after:  %s\n", leaf.NotAfter.UTC().Format(time.RFC3339))
}
