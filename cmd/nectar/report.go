package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nectar-honeypot/nectar/internal/config"
	"github.com/nectar-honeypot/nectar/internal/telemetry"
)

func runReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional path to config.yaml")
	dbPath := fs.String("db", "", "optional path to SQLite database (defaults to <data_dir>/nectar.db)")
	lastStr := fs.String("last", "24h", "lookback duration (e.g. 24h, 7d, 30d)")
	format := fs.String("format", "md", "output format: md or json")
	outPath := fs.String("out", "", "optional output file path (defaults to stdout)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	dur, err := parseDuration(*lastStr)
	if err != nil {
		return fmt.Errorf("invalid --last: %w", err)
	}

	fmtName := strings.ToLower(strings.TrimSpace(*format))
	if fmtName != "md" && fmtName != "json" {
		return fmt.Errorf("unsupported --format %q (expected md or json)", *format)
	}

	resolvedDB := strings.TrimSpace(*dbPath)
	if resolvedDB == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
		resolvedDB = filepath.Join(cfg.DataDir, "nectar.db")
	}

	store, err := telemetry.OpenStore(resolvedDB)
	if err != nil {
		return fmt.Errorf("open store %q: %w", resolvedDB, err)
	}
	defer store.Close()

	since := time.Now().UTC().Add(-dur)
	rep, err := store.Report(since)
	if err != nil {
		return fmt.Errorf("generate report: %w", err)
	}

	var rendered string
	if fmtName == "json" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal report json: %w", err)
		}
		rendered = string(b) + "\n"
	} else {
		rendered = renderReportMarkdown(rep, *lastStr)
	}

	if target := strings.TrimSpace(*outPath); target != "" {
		if dir := filepath.Dir(target); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("create output dir: %w", err)
			}
		}
		if err := os.WriteFile(target, []byte(rendered), 0o600); err != nil {
			return fmt.Errorf("write report %q: %w", target, err)
		}
		return nil
	}

	_, err = io.WriteString(os.Stdout, rendered)
	return err
}

// parseDuration parses standard Go durations plus a day suffix "d" (e.g., "7d", "30d", "1d12h").
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("duration is empty")
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return 0, fmt.Errorf("duration must be positive, got %q", s)
		}
		return d, nil
	}

	idx := strings.IndexByte(s, 'd')
	if idx <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	daysPart := s[:idx]
	rest := s[idx+1:]
	days, err := strconv.ParseFloat(daysPart, 64)
	if err != nil || days < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	total := time.Duration(days * float64(24*time.Hour))
	if rest != "" {
		tail, err := time.ParseDuration(rest)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", s, err)
		}
		total += tail
	}
	if total <= 0 {
		return 0, fmt.Errorf("duration must be positive, got %q", s)
	}
	return total, nil
}

func renderReportMarkdown(rep telemetry.Report, window string) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Nectar — Raport telemetrii (%s)\n\n", window)
	fmt.Fprintf(&b, "- **Zakres:** `%s` → `%s`\n",
		rep.Since.UTC().Format(time.RFC3339),
		rep.Until.UTC().Format(time.RFC3339),
	)
	fmt.Fprintf(&b, "- **Tokeny (estimated):** o200k = `%s`, claude = `%s`, sentencepiece = `%s`\n",
		fmtInt(rep.TokensO200k),
		fmtInt(rep.TokensClaude),
		fmtInt(rep.TokensSP),
	)
	fmt.Fprintf(&b, "- **Szacowany koszt spalony (estimated USD):** `$%.4f`\n\n", rep.EstUSDBurned)

	b.WriteString("## Podsumowanie KPI\n\n")
	b.WriteString("| Metryka | Wartość |\n")
	b.WriteString("| :--- | ---: |\n")
	fmt.Fprintf(&b, "| Zdarzenia łącznie | %s |\n", fmtInt(rep.TotalEvents))
	fmt.Fprintf(&b, "| Kampanie | %s |\n", fmtInt(rep.TotalCampaigns))
	fmt.Fprintf(&b, "| Kampanie cross-protocol (depth ≥ 2) | %s |\n", fmtInt(rep.CrossProtoCampaign))
	fmt.Fprintf(&b, "| Sesje interaktywne | %s |\n", fmtInt(rep.TotalSessions))
	fmt.Fprintf(&b, "| Przechwycone prompty LLM | %s |\n", fmtInt(rep.TotalPrompts))
	fmt.Fprintf(&b, "| Uploady (kwarantanna) | %s |\n", fmtInt(rep.TotalUploads))
	fmt.Fprintf(&b, "| Honey-creds wydane | %s |\n", fmtInt(rep.CredsIssued))
	fmt.Fprintf(&b, "| Honey-creds użyte (redeemed) | %s |\n", fmtInt(rep.CredsRedeemed))
	b.WriteByte('\n')

	b.WriteString("## Zdarzenia wg protokołu\n\n")
	if len(rep.ByProtocol) == 0 {
		b.WriteString("_Brak zdarzeń._\n\n")
	} else {
		b.WriteString("| Protokół | Zdarzenia |\n")
		b.WriteString("| :--- | ---: |\n")
		for _, k := range sortedKeys(rep.ByProtocol) {
			fmt.Fprintf(&b, "| `%s` | %s |\n", escapeCell(k), fmtInt(rep.ByProtocol[k]))
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Zdarzenia wg klasy aktora\n\n")
	if len(rep.ByActorClass) == 0 {
		b.WriteString("_Brak sklasyfikowanych aktorów._\n\n")
	} else {
		b.WriteString("| Klasa aktora | Zdarzenia |\n")
		b.WriteString("| :--- | ---: |\n")
		for _, k := range sortedKeys(rep.ByActorClass) {
			fmt.Fprintf(&b, "| `%s` | %s |\n", escapeCell(k), fmtInt(rep.ByActorClass[k]))
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Najaktywniejsze kampanie\n\n")
	if len(rep.TopCampaigns) == 0 {
		b.WriteString("_Brak kampanii w wybranym oknie._\n\n")
	} else {
		b.WriteString("| Campaign ID | Aktor | Depth | Protokoły | Tokeny (o200k, est.) | Est. USD | Ostatnia aktywność |\n")
		b.WriteString("| :--- | :--- | ---: | :--- | ---: | ---: | :--- |\n")
		for _, c := range rep.TopCampaigns {
			last := "-"
			if !c.LastSeen.IsZero() {
				last = c.LastSeen.UTC().Format("2006-01-02 15:04:05Z")
			}
			actor := c.ActorClass
			if actor == "" {
				actor = "unknown"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | `%s` | %s | $%.4f | `%s` |\n",
				escapeCell(c.CampaignID),
				escapeCell(actor),
				c.KillChainDepth,
				escapeCell(strings.Join(c.ProtocolsTouched, ", ")),
				fmtInt(c.TotalTokensO200k),
				c.EstUSDBurned,
				last,
			)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Ostatnie sesje interaktywne\n\n")
	if len(rep.RecentSessions) == 0 {
		b.WriteString("_Brak sesji w wybranym oknie._\n")
	} else {
		for _, s := range rep.RecentSessions {
			started := "-"
			if !s.StartedAt.IsZero() {
				started = s.StartedAt.UTC().Format("2006-01-02 15:04:05Z")
			}
			fmt.Fprintf(&b, "### `%s` (%s, `%s`)\n\n", escapeCell(s.SessionID), strings.ToUpper(escapeCell(s.Protocol)), started)
			fmt.Fprintf(&b, "- **Kampania:** `%s` | **User:** `%s` | **Auth:** `%s`\n",
				escapeCell(s.CampaignID), escapeCell(s.Username), escapeCell(s.AuthType))
			if s.SummaryText != "" {
				fmt.Fprintf(&b, "- **Podsumowanie:** %s\n", strings.ReplaceAll(s.SummaryText, "\n", " "))
			}
			b.WriteByte('\n')
		}
	}

	return b.String()
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

func escapeCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func fmtInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ' ')
		}
		out = append(out, c)
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}
