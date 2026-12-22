# Nectar — Status implementacji (MVP)

Dokument zestawia stan implementacji względem [`DESIGN.md`](DESIGN.md) po rundzie MVP (**Etap 1 + Etap 2 + Etap 3a + pakowanie/dokumentacja**).

**Wersja:** `0.1.0-mvp`  
**Toolchain:** Go `1.27.5` (`CGO_ENABLED=0`, SQLite pure-Go `modernc.org/sqlite`)

---

## 1. Tabela modułów wg DESIGN.md

Legenda: **done** — zaimplementowane i przetestowane; **partial** — zaimplementowane z opisanymi uproszczeniami; **deferred (3b/3c/4)** — zaplanowane na kolejne etapy.

| Sekcja DESIGN.md | Moduł / Funkcja | Pakiet / Plik | Status | Uwagi |
| :--- | :--- | :--- | :--- | :--- |
| 3.1 | Deterministyczny generator HMAC + dual secret | `internal/core/seed.go` | **done** | `current` + `previous`, ChaCha8 PRNG, `IPHash` (rotacja 30d) |
| 3.2 | Hybryda CFG + pre-baked korpus (`go:embed`) | `internal/core/engine.go`, `corpus/` | **partial** | 9 formatów, 180 bloków (~137 KB JSON) zamiast docelowych 5–10 MB |
| 3.3 | Estymator wielomodelowy (`o200k`/`claude`/`sp`) | `corpus/cmd/tokcount`, `internal/core` | **partial** | `o200k_base` offline przez tiktoken; `claude` (×1.10) i `sp` (×1.15) szacowane |
| 3.4 | Cross-Protocol Honey-Creds + korelacja | `internal/honeycreds` | **done** | `Issue`, `Verify` (current/previous), `LookupByPassword`, `Redeem`, `ip_hop` |
| 3.5 | Adaptacyjny kontroler Slow-Drip + Endlessh | `internal/tarpit` | **done** | 3–12 KB/s ±20% jitter, cel >85% completion |
| 3.6 | Persony i anti-fingerprinting | `personas/`, `internal/config`, `internal/identity` | **done** | 3 persony YAML, klucze SSH ed25519+RSA 3072, cert TLS bez `localhost`, `--regen-identity` |
| 4.1 | HTTP/HTTPS labirynt + Snare/Tanner + kwarantanna | `internal/proto/http` | **partial** | Labirynt 40–100 KB, canaries, LFI/SQLi/RCE/Log4Shell/SSRF, kwarantanna SHA-256 `0400`; SEO whitelist bez rDNS |
| 4.2 | MCP (`8081`, JSON-RPC 2.0 HTTP + legacy SSE) | `internal/proto/mcp` | **done** | Ghost tools, Context Bombs 20–80 KB z honey-creds i `next_cursor` |
| 4.2 | Ollama (`11434`) & OpenAI/vLLM (`8000`) | `internal/proto/ollama`, `internal/proto/openai` | **partial** | Zapis promptów, NDJSON/SSE slow stream; strumień kończy się po ~2 KB tekstu |
| 4.3 | VFS w pamięci + symulacja komend + IMDS | `internal/vfs` | **partial** | Overlay per sesja, `curl`/`wget`/`apt`/`pip`, IMDS `AKIA...`; brak `$(...)` i heredoc |
| 4.3 | SSH Dual-Mode (Endlessh + Cowrie) | `internal/proto/ssh` | **partial** | Anty-HASSH, `accept_root_any`, `honey_creds_priority`, asciicast v2; brak `sftp` i `direct-tcpip` |
| 4.4 | Telnet (`cowrie-iot`) | — | **deferred (3c)** | Zaplanowany w Etapie 3c |
| 4.5 | Redis (`6379`, RESP2/RESP3) | `internal/db/redis` | **partial** | `HELLO`, `AUTH` (honey-cred), `INFO`, `KEYS`, `SCAN`, `GET`, `CONFIG SET`, `SLAVEOF`, `MODULE LOAD`; brak `MULTI`/`EVAL`/`SUBSCRIBE` |
| 4.5 | PostgreSQL (`5432`) | — | **deferred (3b)** | Ostrzeżenie przy włączeniu w configu |
| 4.5 | MySQL / MariaDB (`3306`) | — | **deferred (3b)** | Ostrzeżenie przy włączeniu w configu |
| 4.5 | MongoDB (`27017`) | — | **deferred (3b)** | Ostrzeżenie przy włączeniu w configu |
| 4.5 | Elasticsearch (`9200`) | — | **deferred (3b)** | Ostrzeżenie przy włączeniu w configu |
| 4.5 | MSSQL / TDS (`1433`) | — | **deferred (3b)** | Ostrzeżenie przy włączeniu w configu |
| 4.6 | K8s (`6443`), Vault (`8200`), Docker (`2375`) | — | **deferred (3c)** | Ostrzeżenie przy włączeniu w configu |
| 4.6 | DNS Canary (`53/udp`) & Embedded Canarytokens | `docs/canary-dns.md` | **deferred (3c)** | Dokumentacja planowanego modułu gotowa |
| 4.6 | FTP, SMTP, ADB, Heralding, ICS, Honeytrap | — | **deferred (3c)** | Ostrzeżenie przy włączeniu w configu |
| 5.1 | TLS JA4 / JA4H Fingerprinting | `internal/tlsfp` | **partial** | JA4 (FoxIO TCP/TLS) + JA4H (posortowane nagłówki); brak HTTP/2 fingerprintu |
| 5.1–5.2 | Prometheus `/metrics` (niska kardynalność) | `internal/telemetry/metrics.go` | **done** | Wszystkie 20 metryk z sekcji 5.2 i 10.7 na izolowanym rejestrze |
| 5.3 | Ring-buffer + SQLite WAL + retencja + VictoriaLogs | `internal/telemetry/{ring,store,victorialogs}.go` | **partial** | Pełny schemat i retencja; USD liczone stałym przelicznikiem (`$2.50/1M o200k`) zamiast `pricing.yaml` |
| 5.4 | Forensics (intencje, MITRE, IOC, raport, asciicast v2) | `internal/forensics` | **done** | Łańcuchy komend, auto-dekoder base64/hex, `ClassifyQuery`, `CastRecorder` |
| 5.4 / 12.1 | Klasyfikator aktorów i wykrywanie skanerów | `internal/classify` | **done** | `seo_bot`, `ai_crawler`, `reasoning_agent`, `ai_agent`, `bot`, `scanner`, `human` |
| 5.5 | Atrybucja CIDR AI, CrowdSec/AbuseIPDB/MISP, webhooki | — | **deferred (4)** | Wymaga sidecara `nectar-egress` |
| 6 | Limity anti-Self-DoS i brak `os/exec` | `internal/limits`, `test/security/noexec_test.go` | **done** | Per IP, `/24`/`/64`, global, `long_streams`, AST test blokujący `os/exec` |
| 6 / 7 | `Dockerfile`, `docker-compose.yml` (`nano`/`tpot-lite`), Grafana | `deploy/` | **partial** | Hardening + dashboard JSON + provisioning + walidacja YAML/JSON; brak lokalnego Dockera |
| 6.4 | Sidecar `nectar-egress` | — | **deferred (4)** | Zaplanowany w Etapie 4 |
| 10 / 12.1 | Nano Web UI + CLI (`serve`, `report`, `identity`, `version`) | `internal/ui`, `cmd/nectar` | **done** | Vanilla JS (bez CDN, bez `innerHTML`), auth Bearer/Basic, odtwarzacz asciicast v2 |
| 12.1 | Dokumentacja i cennik | `README.md`, `SECURITY.md`, `pricing.yaml`, `docs/` | **done** | `privacy.md`, `ops.md`, `canary-dns.md` |

---

## 2. Znane odchylenia od specyfikacji

1. **Tokeny `claude` i `sp`:** szacowane mnożnikami względem `o200k_base` (`×1.10` i `×1.15`), oznaczone flagą `estimated: true`.
2. **Rozmiar korpusu:** 180 bloków (`internal/core/corpusdata/blocks.json`, ~137 KB) zamiast 5–10 MB — łatwe do rozszerzenia przez dopisanie źródeł w `corpus/src/` i ponowne uruchomienie `corpus/cmd/tokcount`.
3. **Brak odcisku HTTP/2:** `JA4H` wyliczane z posortowanych nazw nagłówków (`net/http` nie zachowuje kolejności z sieci).
4. **SEO whitelist bez rDNS:** statycznie osadzone prefiksy CIDR Googlebot/Bingbot (celowe zachowanie zasady zero-DNS/zero-egress).
5. **Strumień Ollama / OpenAI:** kończy się po wyczerpaniu wygenerowanego bloku (~2 KB tekstu), a nie działa jako nieskończona pętla do `maxDur`.
6. **SSH:** brak obsługi podsystemu `sftp`, tunelowania `direct-tcpip` oraz pełnej edycji linii readline.
7. **VFS:** brak podstawień `$(...)` / backticków oraz heredoc `<<EOF`.
8. **Redis:** brak `MULTI`/`EXEC`, `EVAL`/`SCRIPT` i `SUBSCRIBE`/`PSUBSCRIBE`.
9. **Szacowanie USD:** `telemetry.Store` używa stałego przelicznika `$2.50 / 1M` tokenów `o200k`, nie ładuje jeszcze dynamicznie `pricing.yaml` w runtime.
10. **Brak Etapu 4 (`nectar-egress`):** brak webhooków (Discord/Telegram/Slack), eksportu CrowdSec/AbuseIPDB/STIX/MISP, dziennego digestu oraz aktualizacji list CIDR AI.
11. **Brak testu Docker lokalnie:** `deploy/Dockerfile` i `deploy/docker-compose.yml` zwalidowano składniowo (YAML/JSON + cross-build statycznej binarki Linux `CGO_ENABLED=0`), ale w środowisku dev nie było Dockera.

---

## 3. Wyniki weryfikacji końcowej

### Testy jednostkowe, integracyjne i bezpieczeństwa
- `gofmt -l .` — czysto (0 niesformatowanych plików po `gofmt -w`).
- `go vet ./...` — **PASS** (exit 0).
- `go test ./... -count=1` — **PASS** we wszystkich 22 pakietach z testami.
- `TestKillChainHTTPToSSHToRedis` — **PASS** (0.10s): `GET /.env` → `SSH` (`auth_type=honey_cred`, `cat /opt/app/.env`) → `Redis` (`AUTH` + `KEYS *` 280 kluczy) zapisane jako **jedna kampania** (`protocols_touched: [http, ssh, redis]`, `kill_chain_depth: 3`).
- `TestContainerConfigValid` — **PASS** (`deploy/config.container.yaml` ładuje się bez błędów i ostrzeżeń persony).
- `TestConfigExampleValid` — **PASS**.
- `TestNoOSExecImports` — **PASS** (70 plików `.go`, zero importów `os/exec`).

### Fuzzing (po 20 s każdy, 0 awarii)
| Pakiet | Test | Wykonania | Korpus końcowy | Czas | Wynik |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `internal/tlsfp` | `FuzzParseClientHello` | 4 635 612 | 193 | 20.691s | **PASS** |
| `internal/db/redis` | `FuzzParseCommand` | 934 131 | 36 | 21.382s | **PASS** |
| `internal/vfs` | `FuzzExec` | 1 508 150 | 710 | 21.215s | **PASS** |
| `internal/forensics` | `FuzzAnalyze` | 92 007 | 253 | 21.485s | **PASS** |

### Benchmark generacji 50 KB (Ryzen 7 9800X3D, Windows/amd64)
| Benchmark | Czas/op | Przepustowość | Alokacje | Próg (DESIGN.md 9.2) |
| :--- | ---: | ---: | ---: | :--- |
| `BenchmarkGenerate50KBHTML-16` | **0.017 ms** (17 159 ns) | 2 996.79 MB/s | 63 870 B / 83 allocs | < 1 ms ✅ |
| `BenchmarkGenerate50KBJSON-16` | **0.031 ms** (30 961 ns) | 1 664.17 MB/s | 62 025 B / 64 allocs | < 1 ms ✅ |

### Kompilacja statyczna i test dymny
- Linux amd64 (`CGO_ENABLED=0`): `bin/nectar` — **17 035 424 B** ✅
- Windows amd64 (`CGO_ENABLED=0`): `bin/nectar.exe` — **17 121 792 B** ✅
- Smoke test (`nectar.exe serve --config config.dev.yaml`):
  - `GET /robots.txt` → zawiera `Disallow: /internal-docs/`
  - `GET /.env` → `APP_NAME=edge-api-gateway`, honey-cred `svc_sync_0463` (bez wycieku nazwy `nectar`)
  - `GET /internal-docs/architecture/rev-4.2?page=2` → spalone tokeny: `o200k=20055`, `claude=22032`, `sp=23031`
  - `GET :9090/healthz` → `{"db_size_bytes":147584,"status":"ok"}`
  - `GET :9090/metrics` → zawiera `nectar_build_info`, `nectar_canary_hits_total`, `nectar_tokens_burned_total`
  - `nectar.exe report --config config.dev.yaml --last 1h --format md` → poprawny raport Markdown (4 zdarzenia, 1 kampania, 1 honey-cred wydany).
