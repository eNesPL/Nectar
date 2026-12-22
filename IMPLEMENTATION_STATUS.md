# Nectar — Status implementacji (Etapy 1–4 kompletne)

Dokument zestawia stan implementacji względem [`DESIGN.md`](DESIGN.md) po pełnej implementacji wszystkich etapów (**Etap 1 + 2 + 3a + 3b + 3c + 4**).

**Wersja:** `0.2.0`  
**Toolchain:** Go `1.27.5` (`CGO_ENABLED=0`, SQLite pure-Go `modernc.org/sqlite`)

---

## 1. Tabela modułów wg DESIGN.md

Legenda: **done** — zaimplementowane i przetestowane; **partial** — zaimplementowane z opisanymi uproszczeniami (np. brak lokalnego Dockera lub mniejszy korpus).

| Sekcja DESIGN.md | Moduł / Funkcja | Pakiet / Plik | Status | Uwagi |
| :--- | :--- | :--- | :--- | :--- |
| 3.1 | Deterministyczny generator HMAC + dual secret | `internal/core/seed.go` | **done** | `current` + `previous`, ChaCha8 PRNG, `IPHash` (rotacja 30d) |
| 3.2 | Hybryda CFG + pre-baked korpus (`go:embed`) | `internal/core/engine.go`, `corpus/` | **partial** | 9 formatów, 180 bloków (~137 KB JSON) — łatwe do rozszerzenia do 5–10 MB |
| 3.3 | Estymator wielomodelowy (`o200k`/`claude`/`sp`) + `pricing.yaml` | `corpus/cmd/tokcount`, `internal/telemetry/pricing.go` | **partial** | `o200k_base` offline; `claude` (×1.10) i `sp` (×1.15) estymowane; dynamiczny loader `pricing.yaml` w runtime |
| 3.4 | Cross-Protocol Honey-Creds + korelacja | `internal/honeycreds` | **done** | `Issue`, `Verify` (current/previous), `LookupByPassword`, `Redeem`, `ip_hop` |
| 3.5 | Adaptacyjny kontroler Slow-Drip + Endlessh | `internal/tarpit` | **done** | 3–12 KB/s ±20% jitter, cel >85% completion |
| 3.6 | Persony i anti-fingerprinting | `personas/`, `internal/config`, `internal/identity` | **done** | 3 persony YAML, klucze SSH ed25519+RSA 3072, cert TLS bez `localhost`, `--regen-identity` |
| 4.1 | HTTP/HTTPS labirynt + Snare/Tanner + kwarantanna | `internal/proto/http` | **partial** | Labirynt 40–100 KB, canaries, LFI/SQLi/RCE/Log4Shell/SSRF, kwarantanna SHA-256 `0400`; SEO whitelist bez rDNS |
| 4.2 | MCP (`8081`, JSON-RPC 2.0 HTTP + legacy SSE) | `internal/proto/mcp` | **done** | Ghost tools, Context Bombs 20–80 KB z honey-creds i `next_cursor` |
| 4.2 | Ollama (`11434`) & OpenAI/vLLM (`8000`) | `internal/proto/ollama`, `internal/proto/openai` | **partial** | Zapis promptów, NDJSON/SSE slow stream (~2 KB tekstu na odpowiedź) |
| 4.3 | VFS w pamięci + symulacja komend + IMDS | `internal/vfs` | **partial** | Overlay per sesja, `curl`/`wget`/`apt`/`pip`, IMDS `AKIA...`; brak `$(...)` i heredoc |
| 4.3 | SSH Dual-Mode (Endlessh + Cowrie) | `internal/proto/ssh` | **partial** | Anty-HASSH, `accept_root_any`, `honey_creds_priority`, asciicast v2; brak `sftp` i `direct-tcpip` |
| 4.4 | Telnet (`2323`, router CLI + VFS) | `internal/proto/telnet` | **done** | Negocjacja IAC, honey-creds, `show running-config`/`ip bgp`/`tech-support` (10–40 KB), VFS fallback, asciicast v2 |
| 4.5 | Redis (`6379`, RESP2/RESP3) | `internal/db/redis` | **partial** | `HELLO`, `AUTH` (honey-cred), `INFO`, `KEYS`, `SCAN`, `GET`, `CONFIG SET`, `SLAVEOF`, `MODULE LOAD`; brak `MULTI`/`EVAL`/`SUBSCRIBE` |
| 4.5 | PostgreSQL (`5432`, Wire Protocol v3) | `internal/db/postgres` | **done** | `SSLRequest`, `StartupMessage`, cleartext auth + honey-creds, tabele firmowe z JSONB/UUID, detekcja `COPY TO PROGRAM`/`pg_read_file` |
| 4.5 | MySQL / MariaDB (`3306`, Wire v10) | `internal/db/mysql` | **done** | Handshake v10, `mysql_native_password` + cleartext honey-creds, `SHOW DATABASES/TABLES`, `DESCRIBE`, `INTO OUTFILE` RCE |
| 4.5 | MongoDB (`27017`, `OP_MSG`/`OP_QUERY` + BSON) | `internal/db/mongodb` | **done** | Pure-Go BSON, Context Bombs 14–36 KB z honey-creds, detekcja `dropDatabase` i ransomware `READ_ME_TO_RECOVER` |
| 4.5 | Elasticsearch (`9200`, REST JSON) | `internal/db/elasticsearch` | **done** | `/_cluster/health`, `/_cat/indices`, `/_search` (10–40 KB + honey-creds), detekcja `script_fields`/`runtime_mappings` i `DELETE /*` |
| 4.5 | MSSQL (`1433`, TDS 7.x) | `internal/db/mssql` | **done** | `Pre-Login`, `Login7` (UTF-16LE + dekodowanie XOR `0xA5`, `sa` + honey-creds), `SQL Batch` (`xp_cmdshell`/`sp_configure`) |
| 4.6 | Kubernetes API (`6443`, HTTPS/HTTP) | `internal/proto/k8s` | **done** | `SecretList` (base64 honey-creds + `AKIA...`), detekcja ucieczki z klastra (`POST /pods`, `T1610`/`T1611`) |
| 4.6 | HashiCorp Vault (`8200`) | `internal/proto/vault` | **done** | `/v1/sys/health`, `/v1/secret/data/*`, `/v1/kv/data/*`, honey-creds + `AKIA...`, logowanie `X-Vault-Token` |
| 4.6 | Docker Engine API (`2375`) | `internal/proto/docker` | **done** | `/containers/json`, `/containers/{id}/json` (honey-creds w `Env`), `/logs`, detekcja ucieczki kontenera (`T1611`) |
| 4.6 | DNS Canary & Exfiltration Trap (`5353/udp`) | `internal/proto/dns` | **done** | Pure-Go RFC 1035, detekcja `.canary.`/`tok-*` oraz DNS tunneling (`T1048.003`), ochrona anty-amplifikacyjna |
| 4.6 | FTP (`2121`, VFS + kwarantanna `STOR`) | `internal/proto/ftp` | **done** | `USER`/`PASS` (honey-creds), `PASV`, `LIST`/`RETR` z VFS, kwarantanna `STOR` SHA-256 `0400`, zero egressu (`PORT` odrzucane) |
| 4.6 | SMTP (`2525`, tarpit + `AUTH`/`DATA`) | `internal/proto/smtp` | **done** | Tarpit powitalny, `AUTH PLAIN`/`LOGIN` (honey-creds), `VRFY`/`EXPN`, `MAIL`/`RCPT`/`DATA` |
| 4.6 | AdbHoney (`5555`) | `internal/proto/adb` | **done** | Protokół binarny (`CNXN`/`OPEN`/`WRTE`/`OKAY`/`CLSE`), `shell:<cmd>` → `vfs.Session`, `CastRecorder` + `SaveShellSession` |
| 4.6 | Heralding Auth Harvesters (POP3/IMAP/VNC/Socks5) | `internal/proto/heralding` | **done** | 4 lekkie listenery w jednym module, honey-creds, Socks5 `CONNECT` IOC (bez proxowania) |
| 4.6 | ICS / SCADA (Modbus TCP + SNMP UDP) | `internal/proto/ics` | **done** | Modbus FC 01–06/16/43 + SNMP v1/v2c BER/ASN.1, detekcja zapisu `T0855` |
| 4.6 | Honeytrap Catch-All (`tcp_sink`) | `internal/proto/honeytrap` | **done** | Dowolna lista portów, przechwytywanie pierwszych 4 KB (hex/ascii/SHA-256) + tarpit TCP |
| 5.1 | TLS JA4 / JA4H Fingerprinting | `internal/tlsfp` | **partial** | JA4 (FoxIO TCP/TLS) + JA4H (posortowane nagłówki); brak odcisku HTTP/2 |
| 5.1–5.3 | Prometheus `/metrics` + Ring-Buffer + SQLite WAL + VictoriaLogs | `internal/telemetry` | **done** | 20 metryk, retencja, `VACUUM INTO`, `VictoriaLogsPusher`, dynamiczny `pricing.yaml` |
| 5.4 | Forensics + Klasyfikator aktorów | `internal/forensics`, `internal/classify` | **done** | Intencje/MITRE, dekoder base64/hex, raporty sesji, `CastRecorder`, `Tracker` |
| 5.5 | Threat Intel (CIDR AI/chmury + eksport IOC) | `internal/threatintel` | **done** | OpenAI/Anthropic/DeepSeek/Perplexity/Bytespider/AWS/GCP/Azure/DO; eksport JSON, STIX 2.1, CrowdSec, AbuseIPDB z maskowaniem haseł |
| 6.4 | Kolejka zero-egress + sidecar `nectar-egress` | `internal/egress`, `cmd/nectar-egress` | **done** | Kolejka plikowa `/data/egress_queue`, ścisła allowlista hostów, webhooki Discord/Slack/Telegram/Generic, dzienny digest |
| 6 / 7 | `Dockerfile` (`core` + `egress`), `docker-compose.yml` (`nano`/`tpot-lite`/`egress`), Grafana | `deploy/` | **partial** | Hardening + dashboard JSON + provisioning + walidacja YAML/JSON; brak lokalnego Dockera |
| 10 / 12.1 | Nano Web UI + CLI (`serve`, `report`, `identity`, `version`) | `internal/ui`, `cmd/nectar` | **done** | Wszystkie 23 moduły podpięte w `serve.go`, vanilla JS (bez CDN, bez `innerHTML`), odtwarzacz asciicast v2 |
| 12.1 | Dokumentacja i cennik | `README.md`, `SECURITY.md`, `pricing.yaml`, `docs/` | **done** | `privacy.md`, `ops.md`, `canary-dns.md` |

---

## 2. Wyniki weryfikacji końcowej

### Testy jednostkowe, integracyjne i bezpieczeństwa
- `gofmt -l .` — czysto (0 niesformatowanych plików).
- `go vet ./...` — **PASS** (exit 0).
- `go test ./... -count=1` — **PASS we wszystkich 40 pakietach testowych**.
- `TestKillChainHTTPToSSHToRedis` — **PASS**: `HTTP /.env` → `SSH` → `Redis` jako **1 kampania** (`kill_chain_depth: 3`).
- `TestMultiProtocolHoneyCredChainExtended` — **PASS**: `HTTP /.env` → `PostgreSQL` → `FTP` → `Telnet` jako **1 kampania** (`kill_chain_depth >= 4`).
- `TestAllModulesConstructible` — **PASS**: wszystkie **23 moduły** konstruują się i rejestrują poprawnie.
- `TestNoOSExecImports` — **PASS**: zero importów `os/exec` w całym repozytorium.
- `TestContainerConfigValid` & `TestConfigExampleValid` — **PASS**.

### Fuzzing (0 awarii / 0 panik)
| Pakiet | Test | Wykonania | Wynik |
| :--- | :--- | ---: | :--- |
| `internal/tlsfp` | `FuzzParseClientHello` (20s) | 4 635 612 | **PASS** |
| `internal/db/redis` | `FuzzParseCommand` (20s) | 934 131 | **PASS** |
| `internal/vfs` | `FuzzExec` (20s) | 1 508 150 | **PASS** |
| `internal/forensics` | `FuzzAnalyze` (20s) | 92 007 | **PASS** |
| `internal/db/postgres` | `FuzzParseStartup` | 120 170 | **PASS** |
| `internal/db/mysql` | `FuzzParseHandshakeResponse` | 176 652 | **PASS** |
| `internal/db/mongodb` | `FuzzDecodeBSON` | 405 001 | **PASS** |
| `internal/db/mssql` | `FuzzParseLogin7` | 230 508 | **PASS** |
| `internal/proto/adb` | `FuzzParsePacket` | 190 948 | **PASS** |
| `internal/proto/dns` | `FuzzParseQuery` | 66 135 | **PASS** |
| `internal/proto/ics` | `FuzzParseModbusFrame` / `FuzzParseSNMPMessage` | 190 169 | **PASS** |

### Benchmark generacji 50 KB (Ryzen 7 9800X3D, Windows/amd64)
- `BenchmarkGenerate50KBHTML-16`: **0.017 ms** (2 997 MB/s) — cel `< 1 ms` ✅
- `BenchmarkGenerate50KBJSON-16`: **0.031 ms** (1 664 MB/s) — cel `< 1 ms` ✅

### Kompilacja statyczna (`CGO_ENABLED=0`)
- Linux amd64: `bin/nectar` (**18.2 MB**), `bin/nectar-egress` (**13.2 MB**) ✅
- Windows amd64: `bin/nectar.exe` (**18.3 MB**), `bin/nectar-egress.exe` (**13.3 MB**) ✅
