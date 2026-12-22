package main

import (
	"fmt"
	"io"
	"os"
)

// Version is set at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	sub := args[0]
	rest := args[1:]

	var err error
	switch sub {
	case "serve":
		err = runServe(rest)
	case "report":
		err = runReport(rest)
	case "identity":
		err = runIdentity(rest)
	case "version":
		fmt.Fprintf(stdout, "nectar %s\n", Version)
		return 0
	case "-h", "--help", "help":
		printUsage(stderr)
		return 1
	default:
		fmt.Fprintf(stderr, "unknown command: %q\n\n", sub)
		printUsage(stderr)
		return 1
	}

	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Nectar — Anti-AI Multi-Protocol Honeypot

Usage:
  nectar <command> [flags]

Commands:
  serve [--config path] [--regen-identity]
      Start the honeypot listeners, telemetry pipeline, and Nano Web UI.

  report [--config path] [--db path] [--last 24h] [--format md|json] [--out path]
      Generate a telemetry summary report from the SQLite database.

  identity show|regen [--config path]
      Display or regenerate the persistent persona identity (hostname, SSH keys, TLS cert).

  version
      Print the Nectar version string.`)
}
