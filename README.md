# Nectar — Anti-AI Multi-Protocol Honeypot („T-Pot Lite”)

**Nectar** to lekki, wyłącznie defensywny honeypot wieloprotokołowy w pojedynczej statycznej binarce Go, zaprojektowany pod erę crawlerów AI, autonomicznych agentów pentestingowych i modeli rozumujących (*reasoning*).

Zamiast ciężkiego stosu ELK (8–16 GB RAM), oferuje dwa profile wdrożeniowe:
- **`nano`** — 1 kontener (`nectar-core`, `distroless:nonroot`, docelowo ~80–150 MB RAM),
- **`tpot-lite`** — 4 kontenery (`nectar-core` + VictoriaMetrics + VictoriaLogs + Grafana, docelowo ~400–550 MB RAM).

> Szacowane wartości RAM są celami projektowymi do potwierdzenia benchmarkiem (`DESIGN.md` §9.2).

---

## Architektura w skrócie

- **Deterministyczny silnik bezstanowy (`internal/core`):** treści generowane są z `HMAC-SHA256(SERVER_SECRET, protocol || ":" || normalized_resource_id)` w oparciu o pre-baked korpus (`go:embed`) i gramatykę CFG — zero bazy danych dla treści, niska perpleksja i wysoka gęstość tokenów BPE.
- **Pre-kalkulowane tokenizery (`o200k`, `claude`, `sentencepiece`):** zliczanie w $O(1)$ CPU (wartości `claude`, `sentencepiece` oraz koszty USD oznaczane są jako `estimated` — zob. [`pricing.yaml`](pricing.yaml)).
- **Cross-Protocol Honey-Creds (`internal/honeycreds`):** unikalne poświadczenia wstrzykiwane w HTTP (`/.env`) / MCP i korelowane przy użyciu w SSH lub Redisie w jedną kampanię (kill-chain).
- **Adaptacyjny Slow-Drip (`internal/tarpit`):** strojenie prędkości strumieni pod `stream_completion_ratio > 85%`.
- **Dual-Path Telemetry (`internal/telemetry`):** hot path `/metrics` (Prometheus, niska kardynalność) oraz cold path przez nieblokujący ring-buffer (`drop-on-full`) do SQLite WAL (i opcjonalnie VictoriaLogs).
- **Wbudowany Nano Web UI (`internal/ui`):** podgląd kampanii, pełna chronologiczna historia zdarzeń i żądań scraperów (URL + query string, User-Agent, Referer, JA4/JA4H), zapytania GraphQL bez zmiennych, raporty sesji i `asciicast v2` replay, `/healthz` i `/metrics` (uwierzytelnianie tokenem/Basic Auth).
- **Zero `os/exec` i brak egressu:** obraz końcowy `gcr.io/distroless/static-debian12:nonroot`, VFS wyłącznie w pamięci, kwarantanna uploadów w osobnym wolumenie bez wykonywania.

Pełna specyfikacja architektoniczna znajduje się w [`DESIGN.md`](DESIGN.md).

---

## Status etapów (vs `DESIGN.md` §8)

| Etap | Zakres | Status w repo |
| :--- | :--- | :--- |
| **Etap 1** | Core (HMAC/CFG/korpus), persony, identity, JA4 (`tlsfp`), forensics + `asciicast v2`, telemetria (`/metrics`, ring-buffer, SQLite), Nano Web UI, CLI `report` | **MVP / w repo** |
| **Etap 2** | HTTP/HTTPS labirynt + emulacja podatności + kwarantanna + SEO zero-FP, MCP (`8081`), Ollama (`11434`), OpenAI/vLLM (`8000`) | **MVP / w repo** |
| **Etap 3a** | VFS w pamięci + SSH (Dual-mode) + Redis (`6379`) — kill-chain `HTTP → SSH → Redis` | **MVP (częściowo w toku: VFS i Redis w repo; SSH/entry CLI do dokończenia)** |
| **Etap 3b** | PostgreSQL (`5432`), MySQL (`3306`), MongoDB (`27017`), Elasticsearch (`9200`), opcjonalnie MSSQL (`1433`) | **Planowany** |
| **Etap 3c** | Telnet, ADB (`5555`), K8s (`6443`), Vault (`8200`), Docker (`2375`), DNS Canary (`53/udp`), FTP/SMTP, Heralding, Honeytrap, ICS | **Planowany** |
| **Etap 4** | Threat Intel / atrybucja CIDR, webhooki (`nectar-egress`), eksport STIX/MISP/CrowdSec, pakiety wdrożeniowe i Grafana | **Wdrożenie/Grafana/Docs gotowe; `nectar-egress` i integracje TI planowane** |

---

## Szybki start — lokalnie (Go)

Wymagania: **Go 1.27+** (zgodnie z [`go.mod`](go.mod)).

```bash
# Uruchomienie testów
go test ./...

# Zbudowanie binarki
go build -trimpath -o nectar ./cmd/nectar

# Start z konfiguracją (np. deploy/config.container.yaml po dostosowaniu ścieżek)
./nectar serve --config ./config.yaml

# Raport CLI z ostatnich 24h (Markdown lub JSON)
./nectar report --db ./data/nectar.db --last 24h --format md
./nectar report --db ./data/nectar.db --last 7d --format json --out report.json
```

---

## Szybki start — Docker Compose (`nano` i `tpot-lite`)

### 1. Wygeneruj sekrety

```bash
mkdir -p deploy/secrets
openssl rand -hex 32 > deploy/secrets/nectar_secret
openssl rand -hex 24 > deploy/secrets/nectar_ui
openssl rand -base64 24 > deploy/secrets/grafana_admin_password
chmod 0400 deploy/secrets/*
sudo chown 65532:65532 deploy/secrets/nectar_secret deploy/secrets/nectar_ui
sudo chown 472:472 deploy/secrets/grafana_admin_password
```

> Na hoście przenieś administracyjne SSH z portu `22` na inny port przed mapowaniem `22:2222`.

### 2. Uruchom wybrany profil

```bash
# Profil nano (sam nectar-core)
docker compose -f deploy/docker-compose.yml --profile nano up -d --build

# Profil tpot-lite (nectar-core + VictoriaMetrics + VictoriaLogs + Grafana)
docker compose -f deploy/docker-compose.yml --profile tpot-lite up -d --build
```

> Aby wysyłać logi zdarzeń JSON do VictoriaLogs w profilu `tpot-lite`, ustaw `telemetry.victoria_logs_url: "http://victorialogs:9428"` w [`deploy/config.container.yaml`](deploy/config.container.yaml).

### 3. Dostęp do panelu i Grafany

Panele są mapowane wyłącznie na `127.0.0.1` po stronie hosta — użyj tunelu SSH:

```bash
ssh -L 9090:127.0.0.1:9090 -L 3000:127.0.0.1:3000 user@twoj-vps
```

- **Nano Web UI:** `http://127.0.0.1:9090` (token z `deploy/secrets/nectar_ui`, nagłówek `Authorization: Bearer <token>` lub Basic Auth),
- **Healthcheck:** `http://127.0.0.1:9090/healthz`,
- **Metryki Prometheus:** `http://127.0.0.1:9090/metrics`,
- **Grafana (`tpot-lite`):** `http://127.0.0.1:3000` (login `admin`, hasło z `deploy/secrets/grafana_admin_password`, dashboard *Nectar — Anti-AI Honeypot Overview*).

---

## Dokumentacja

- [`DESIGN.md`](DESIGN.md) — pełna architektura, budżet zasobów, kontrakty danych i kryteria testów
- [`SECURITY.md`](SECURITY.md) — polityka bezpieczeństwa, model zagrożeń, zgłaszanie podatności i etyka
- [`pricing.yaml`](pricing.yaml) — wersjonowany cennik modeli LLM (`mini` / `frontier` / `reasoning`, `estimated`)
- [`docs/ops.md`](docs/ops.md) — wdrożenie, hardening, rotacja `SERVER_SECRET`, backup `VACUUM INTO`, aktualizacje i alerty
- [`docs/privacy.md`](docs/privacy.md) — RODO, hashowanie IP z rotowaną solą, retencja, `mask_passwords` i ochrona zero-FP
- [`docs/canary-dns.md`](docs/canary-dns.md) — projekt planowanego modułu DNS Canary (`53/udp`, Etap 3c)
