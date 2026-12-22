package forensics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/nectar-honeypot/nectar/internal/core"
)

// BuildReport constructs a structured forensic session dossier with a Polish ExecutiveSummary,
// deduplicated intents, MITRE ATT&CK tags, and extracted IOCs.
func BuildReport(in SessionInput) Report {
	var allIntents []Intent
	seenIntents := make(map[string]struct{})
	var aggIOCs IOCs
	mitreSet := make(map[string]struct{})

	cmds := make([]CommandRecord, len(in.Commands))
	var sumTokens core.TokenCounts
	var sumThinkMs int64
	var thinkCount int64

	for i, c := range in.Commands {
		cp := c
		detected, iocs := Analyze(c.Command)
		aggIOCs.URLs = append(aggIOCs.URLs, iocs.URLs...)
		aggIOCs.Domains = append(aggIOCs.Domains, iocs.Domains...)
		aggIOCs.IPs = append(aggIOCs.IPs, iocs.IPs...)
		aggIOCs.Packages = append(aggIOCs.Packages, iocs.Packages...)
		aggIOCs.SSHKeys = append(aggIOCs.SSHKeys, iocs.SSHKeys...)
		aggIOCs.CronEntries = append(aggIOCs.CronEntries, iocs.CronEntries...)
		aggIOCs.DecodedBase64 = append(aggIOCs.DecodedBase64, iocs.DecodedBase64...)
		aggIOCs.Wallets = append(aggIOCs.Wallets, iocs.Wallets...)

		if len(cp.Intents) == 0 {
			cp.Intents = detected
		} else {
			cp.Intents = append([]Intent(nil), cp.Intents...)
		}

		for _, it := range cp.Intents {
			addIntent(&allIntents, seenIntents, it)
			if it.MITRE != "" {
				mitreSet[it.MITRE] = struct{}{}
			}
		}

		sumTokens.Add(cp.Tokens)
		if cp.ThinkTimeMs > 0 {
			sumThinkMs += cp.ThinkTimeMs
			thinkCount++
		}
		cmds[i] = cp
	}

	aggIOCs = dedupIOCs(aggIOCs)

	mitreTags := make([]string, 0, len(mitreSet))
	for tag := range mitreSet {
		mitreTags = append(mitreTags, tag)
	}
	sort.Strings(mitreTags)

	totalTokens := in.TotalTokens
	if totalTokens.O200k == 0 && totalTokens.Claude == 0 && totalTokens.SP == 0 {
		totalTokens = sumTokens
	}

	avgThinkSec := 0.0
	if thinkCount > 0 {
		avgThinkSec = float64(sumThinkMs) / float64(thinkCount) / 1000.0
	}

	actorClass := in.ActorClass
	if actorClass == "" {
		actorClass = "unknown"
	}

	execSummary := buildExecutiveSummary(in, actorClass, avgThinkSec, allIntents, aggIOCs, totalTokens)

	return Report{
		SessionID:        in.SessionID,
		CampaignID:       in.CampaignID,
		Protocol:         in.Protocol,
		ActorClass:       actorClass,
		ExecutiveSummary: execSummary,
		Intents:          allIntents,
		MITRETags:        mitreTags,
		IOCs:             aggIOCs,
		TotalTokens:      totalTokens,
		EstUSD:           in.EstUSD,
		Commands:         cmds,
	}
}

func buildExecutiveSummary(
	in SessionInput,
	actorClass string,
	avgThinkSec float64,
	intents []Intent,
	iocs IOCs,
	tokens core.TokenCounts,
) string {
	var b strings.Builder

	proto := strings.ToUpper(in.Protocol)
	if proto == "" {
		proto = "UNKNOWN"
	}
	b.WriteString("Sesja ")
	b.WriteString(proto)
	if in.SrcIPHash != "" {
		b.WriteString(" z `")
		b.WriteString(in.SrcIPHash)
		b.WriteByte('`')
	}
	if in.ASN != "" {
		b.WriteString(" (ASN: ")
		b.WriteString(in.ASN)
		b.WriteByte(')')
	}
	b.WriteString(". ")

	if in.Username != "" {
		b.WriteString("Zalogowano jako `")
		b.WriteString(in.Username)
		b.WriteByte('`')
		if in.Password != "" {
			b.WriteString(" (hasło: `")
			b.WriteString(in.Password)
			b.WriteString("`)")
		} else if in.AuthType != "" {
			b.WriteString(" (metoda: ")
			b.WriteString(in.AuthType)
			b.WriteByte(')')
		}
		b.WriteString(". ")
	}

	b.WriteString("Klasyfikacja: **")
	b.WriteString(actorLabel(actorClass))
	b.WriteString("**")
	if avgThinkSec > 0 {
		fmt.Fprintf(&b, " (śr. think time: %.1f s)", avgThinkSec)
	}
	b.WriteString(". ")

	actions := summarizeActions(intents, iocs)
	if len(actions) > 0 {
		b.WriteString("Wykryte działania: ")
		b.WriteString(strings.Join(actions, ", "))
		b.WriteString(". ")
	} else {
		b.WriteString("Wykryte działania: brak podejrzanych akcji. ")
	}

	fmt.Fprintf(&b, "Spalone tokeny: **%s o200k (~$%.2f)**.", formatInt(tokens.O200k), in.EstUSD)
	return b.String()
}

func actorLabel(class string) string {
	switch class {
	case "reasoning_agent":
		return "Reasoning Agent"
	case "ai_agent":
		return "Autonomous AI Agent"
	case "ai_crawler":
		return "AI Crawler"
	case "seo_bot":
		return "SEO Bot"
	case "scanner":
		return "Scanner"
	case "bot":
		return "Automated Bot"
	case "human":
		return "Human"
	default:
		return class
	}
}

func summarizeActions(intents []Intent, iocs IOCs) []string {
	has := make(map[string]bool)
	for _, it := range intents {
		has[it.Name] = true
	}

	var actions []string
	if has["install_attempt"] {
		if len(iocs.Packages) > 0 {
			actions = append(actions, fmt.Sprintf("próba instalacji (`%s`)", strings.Join(iocs.Packages, "`, `")))
		} else {
			actions = append(actions, "próba instalacji pakietów")
		}
	}
	if has["download_attempt"] {
		if len(iocs.URLs) > 0 {
			actions = append(actions, fmt.Sprintf("próba pobrania (`%s`)", strings.Join(iocs.URLs, "`, `")))
		} else {
			actions = append(actions, "próba pobrania payloadu")
		}
	}
	if has["persistence_attempt"] {
		if len(iocs.SSHKeys) > 0 {
			actions = append(actions, "dodanie klucza SSH do `authorized_keys`")
		} else if len(iocs.CronEntries) > 0 {
			actions = append(actions, "utrzymanie dostępu (cron)")
		} else {
			actions = append(actions, "utrzymanie dostępu")
		}
	}
	if has["crypto_miner_attempt"] {
		actions = append(actions, "próba uruchomienia kryptokoparki")
	}
	if has["cred_hunt"] {
		actions = append(actions, "polowanie na poświadczenia")
	}
	if has["lateral"] {
		actions = append(actions, "ruch boczny (lateral movement)")
	}
	if has["evasion"] {
		actions = append(actions, "zacieranie śladów")
	}
	if has["recon"] {
		actions = append(actions, "rekonesans")
	}
	if has["db_rce"] {
		actions = append(actions, "próba RCE w bazie danych")
	}
	if has["db_ransom"] {
		actions = append(actions, "próba ransomware na bazie danych")
	}
	if has["db_drop"] {
		actions = append(actions, "próba usunięcia danych w bazie")
	}
	if has["db_exfil"] {
		actions = append(actions, "eksfiltracja z bazy danych")
	}
	if len(iocs.DecodedBase64) > 0 {
		actions = append(actions, fmt.Sprintf("zdekodowane payloady (%d)", len(iocs.DecodedBase64)))
	}
	return actions
}

func formatInt(n int64) string {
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

// Markdown renders the report as a structured Markdown forensic dossier.
func (r Report) Markdown() string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Raport sesji %s\n\n", r.SessionID)
	fmt.Fprintf(&b, "- **Kampania:** `%s`\n", r.CampaignID)
	fmt.Fprintf(&b, "- **Protokół:** `%s`\n", r.Protocol)
	fmt.Fprintf(&b, "- **Klasyfikacja aktora:** `%s`\n", r.ActorClass)
	if len(r.MITRETags) > 0 {
		fmt.Fprintf(&b, "- **MITRE ATT&CK:** %s\n", strings.Join(r.MITRETags, ", "))
	}
	fmt.Fprintf(&b, "- **Spalone tokeny (estimated):** o200k=`%s`, claude=`%s`, sp=`%s`\n",
		formatInt(r.TotalTokens.O200k),
		formatInt(r.TotalTokens.Claude),
		formatInt(r.TotalTokens.SP),
	)
	fmt.Fprintf(&b, "- **Szacowany koszt:** ~$%.4f\n\n", r.EstUSD)

	b.WriteString("## Podsumowanie\n\n")
	b.WriteString(r.ExecutiveSummary)
	b.WriteString("\n\n")

	b.WriteString("## Wykryte intencje\n\n")
	if len(r.Intents) == 0 {
		b.WriteString("_Brak wykrytych intencji._\n\n")
	} else {
		b.WriteString("| Intencja | Kategoria | MITRE | Szczegóły | Dowód |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
		for _, it := range r.Intents {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s | `%s` |\n",
				escapeMD(it.Name),
				escapeMD(it.Category),
				escapeMD(it.MITRE),
				escapeMD(it.Detail),
				escapeMD(truncate(it.Evidence, 80)),
			)
		}
		b.WriteString("\n")
	}

	b.WriteString("## IOCs\n\n")
	iocRows := collectIOCRows(r.IOCs)
	if len(iocRows) == 0 {
		b.WriteString("_Brak wyekstrahowanych IOCs._\n\n")
	} else {
		b.WriteString("| Typ | Wartość |\n")
		b.WriteString("| :--- | :--- |\n")
		for _, row := range iocRows {
			fmt.Fprintf(&b, "| %s | `%s` |\n", row[0], escapeMD(row[1]))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Oś czasu komend\n\n")
	if len(r.Commands) == 0 {
		b.WriteString("_Brak zarejestrowanych komend._\n")
	} else {
		b.WriteString("| Czas | Think time | Komenda | Tokeny (o200k) | Intencje |\n")
		b.WriteString("| :--- | ---: | :--- | ---: | :--- |\n")
		for _, c := range r.Commands {
			ts := "-"
			if !c.TS.IsZero() {
				ts = c.TS.UTC().Format("15:04:05")
			}
			var names []string
			for _, it := range c.Intents {
				names = append(names, it.Name)
			}
			fmt.Fprintf(&b, "| `%s` | %.1f s | `%s` | %s | %s |\n",
				ts,
				float64(c.ThinkTimeMs)/1000.0,
				escapeMD(truncate(c.Command, 120)),
				formatInt(c.Tokens.O200k),
				escapeMD(strings.Join(names, ", ")),
			)
		}
	}

	return b.String()
}

func collectIOCRows(iocs IOCs) [][2]string {
	var rows [][2]string
	add := func(typ string, vals []string) {
		for _, v := range vals {
			rows = append(rows, [2]string{typ, v})
		}
	}
	add("URL", iocs.URLs)
	add("Domain", iocs.Domains)
	add("IP", iocs.IPs)
	add("Package", iocs.Packages)
	add("SSH Key", iocs.SSHKeys)
	add("Cron", iocs.CronEntries)
	add("Wallet", iocs.Wallets)
	add("Decoded Base64/Hex", iocs.DecodedBase64)
	return rows
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}
