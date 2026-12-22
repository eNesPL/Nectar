# Nectar — Projekt systemu Anti-AI Multi-Protocol Honeypot („T-Pot Lite”)

> **Wersja projektu:** 1.1 (Blueprint architektoniczny, po przeglądzie spójności)  
> **Cel:** Lekki honeypot wieloprotokołowy klasy **T-Pot**: profil `nano` (1 kontener, ~80–150 MB RAM) lub `tpot-lite` (4 kontenery z VictoriaMetrics, VictoriaLogs i Grafaną, ~400–550 MB RAM) zamiast 16 GB. Zaprojektowany pod erę **crawlerów AI, autonomicznych agentów pentestingowych i modeli rozumujących**. Wartości RAM są celami do potwierdzenia benchmarkiem (sekcja 9).

---

## 1. Luka rynkowa i założenia projektowe

Analiza obecnego ekosystemu honeypotów (2025–2026) pokazuje cztery wyraźne nurty, z których żaden nie rozwiązuje wszystkich problemów jednocześnie:

| Nurt / Narzędzie | Największa zaleta | Główna wada | Co bierzemy do **Nectar** |
| :--- | :--- | :--- | :--- |
| **T-Pot** (Deutsche Telekom) | Kompletna platforma wieloprotokołowa + bogate dashboardy | Wymaga 8–16 GB RAM (ELK + ~15 kontenerów), brak skupienia na tokenach AI | Ideę „wszystko w jednym” i styl dashboardów — w 25–30× mniejszym budżecie RAM |
| **Cowrie** | Złoty standard interaktywnego SSH/Telnet z VFS i nagrywaniem sesji | Osobny stos Python, statyczny VFS, brak generacji pod tokeny | Interaktywny shell na deterministycznym VFS w pamięci + zapis sesji w formacie **asciicast v2 (session replay)** |
| **Endlessh** | Mikroskopijny narzut RAM, skuteczny tarpit SSH pre-auth | Zatrzymuje tylko proste boty brute-force; agenty AI odrzucają losowy banner | Adaptacyjny tryb pre-auth tarpit dla masowych skanerów |
| **Snare + Tanner** | Dynamiczna emulacja podatności webowych (SQLi, LFI, RCE, SSRF) | Osobny stos Python + Redis | Reaktywny silnik emulacji podatności w HTTP (zwraca fałszywy `/etc/passwd`, zrzuty SQL, output z VFS) |
| **Dionaea & Heralding** | Przechwytywanie plików/malware (Dionaea) + zbieranie haseł z 15+ protokołów (Heralding) | Ciężkie/oddzielne demony | Kwarantanna uploadów (SHA-256 + izolowany zapis `0400`) + lekkie listenery zbierające hasła (POP3, IMAP, VNC, Postgres, Socks5) |
| **AdbHoney & Conpot** | Łapanie botnetów IoT (ADB `5555`) i ataków ICS/SCADA (Modbus/SNMP) | Osobne kontenery bez wspólnej korelacji | Lekkie moduły `adb` (podpięty pod nasz VFS!) i opcjonalny profil `ics` (Modbus/SNMP) |
| **OpenCanary / Honeytrap** | Szeroka emulacja usług (Redis, FTP, SMTP, Docker) + catch-all TCP | Niska interakcja — nie wyczerpuje budżetu agenta AI | Wieloprotokołowe listenery w jednej binarce, rozbudowane o gęste tokenowo odpowiedzi |
| **Nepenthes / Iocaine / Sarracenia** | Bezstanowe, nieskończone labirynty linków dla crawlerów AI | Czysty Markov jest coraz łatwiej wykrywany przez filtry perpleksji | Deterministyczny graf oparty o `HMAC(secret, path)` (zero bazy danych dla treści) |
| **Cloudflare AI Labyrinth** | Niewidzialne pułapki (`nofollow`, `aria-hidden`) + realistyczna treść wygenerowana z góry | Zamknięte w ekosystemie Cloudflare, tylko HTTP | Niewidzialne przynęty zero-FP + **pre-baked korpus offline + CFG** (niska perpleksja) |
| **Caddy-Defender & CrowdSec** | Aktualne zakresy IP firm AI (OpenAI/DeepSeek/Anthropic) + społecznościowe Threat Intel | Działają jako filtry/blokery, nie jako pełne honeypoty | Wbudowana atrybucja zakresów IP AI/chmur + opcjonalny eksport/wzbogacanie z **CrowdSec / AbuseIPDB / MISP** |
| **Thinkst Canarytokens** | Cyfrowe „miny” (DNS/HTTP tripwires) w kluczach AWS, kubeconfig, PDF/SQL | Nie działają jako interaktywny tarpit | Wstrzykiwanie opcjonalnych **Canarytokens** do plików i sekretów eksfiltrowanych przez agentów AI |
| **Beelzebub / Galah** | Wysoki realizm dzięki odpowiedziom z LLM | **Odwrócona asymetria kosztów** — obrońca płaci za GPU/API przy każdym żądaniu bota | Zero LLM w gorącej ścieżce (opcjonalny, cache'owany `llm_escalation` tylko dla rzadkich zapytań) |
| **HoneyMCP / Context Bombs** | Pułapki na nowoczesnych agentów AI (MCP *ghost tools*, przepełnianie kontekstu) | Wąski zakres (pojedynczy protokół) | Wbudowany serwer **MCP (HTTP/SSE)** z *ghost tools* i „context bombami” |
| **VictoriaMetrics + VictoriaLogs** | Zastępstwo dla całego stosu ELK w Go (indeksowanie całego JSON, `LogsQL`) przy ułamku RAM | Brak wbudowanego honeypota | Rdzeń naszego profilu `tpot-lite` (~150 MB zamiast 6–8 GB Elasticsearch) |

### Złota zasada projektu: Asymetria kosztów (> 1 : 10 000)
Wygenerowanie 50 KB gęstej, realistycznej odpowiedzi (~20 000 tokenów BPE) musi kosztować nasz serwer **< 1 ms CPU i ~0 B na dysku**, a po stronie bota/agenta AI powodować realne zużycie tokenów wejściowych, tokenów rozumowania (*reasoning*) oraz czasu blokady workerów.

**Budżet zasobów (uzupełnienie):** zasada dotyczy CPU i dysku. Trzymanie połączeń (slow-drip) kosztuje pamięć: przyjmujemy **~16–32 KB RAM na aktywne połączenie** (gorutyna + bufory), czyli 5000 połączeń ≈ 80–160 MB. Dlatego `global_max_conn` i `mem_limit` są ze sobą powiązane (sekcja 6), a streaming odbywa się z małych, współdzielonych buforów (zero-copy z korpusu `go:embed`).

---

## 2. Architektura wysokopoziomowa

Cała logika sieciowa i generatywna działa jako **jedna statyczna binarka Go (`nectar-core`)** w kontenerze `distroless:nonroot`.

```mermaid
flowchart TB
    subgraph Internet["Ruch przychodzący (Boty, Scrapery, Agenty AI)"]
        T1["HTTP/HTTPS (80, 443) + JA4 TLS"]
        T2["AI APIs: MCP (8081), Ollama (11434),<br/>OpenAI/vLLM (8000)"]
        T3["SSH (22/2222) & Telnet (23)"]
        T4["Databases (PG 5432, MySQL 3306,<br/>Mongo 27017, Redis 6379, ES 9200)"]
        T5["Cloud/Infra (K8s 6443, Vault 8200,<br/>Docker, FTP, SMTP, ADB, DNS 53)"]
        T6["Honeytrap Catch-All TCP"]
    end

    subgraph Container["Kontener: nectar-core (~80-150 MB RAM, distroless/nonroot)"]
        L["Protocol Listeners + Anti-DoS Rate Limiter"]
        CL["Actor Classifier & Adaptive Tarpit Controller"]

        subgraph Core["Shared Anti-AI Core Engine"]
            DET["Deterministic Seed Engine<br/>HMAC-SHA256(secret, path)"]
            CFG["Hybrid CFG + Pre-Baked Corpus<br/>(Token-Dense Templates)"]
            VFS["In-Memory Infinite VFS<br/>(Linux / Cisco Router Profiles)"]
            HC["Cross-Protocol Honey-Creds<br/>(Kill-Chain Correlation)"]
            TOK["Pre-Computed Multi-Tokenizer<br/>(o200k / claude / sentencepiece)"]
        end

        subgraph Tel["Dual-Path Telemetry (Zero-Blocking)"]
            HOT["Hot Path: /metrics (Prometheus)"]
            RB["Async Ring-Buffer (drop-on-full)"]
            DB["SQLite WAL (Sessions & Campaigns)"]
            NUI["Built-in Nano Web UI (127.0.0.1:9090)"]
        end
    end

    subgraph LiteStack["Opcjonalny profil: tpot-lite (+~300 MB RAM)"]
        VM["VictoriaMetrics (~60 MB)"]
        VL["VictoriaLogs (~80 MB, LogsQL)"]
        GF["Grafana + Auto-Dashboard (~160 MB)"]
    end

    T1 & T2 & T3 & T4 & T5 & T6 --> L
    L --> CL
    CL --> Core
    Core --> HOT
    Core --> RB --> DB --> NUI
    HOT -. "scrape (wew. sieć)" .-> VM --> GF
    RB -. "JSON stream (opcjonalnie)" .-> VL --> GF
```

---

## 3. Rdzeń silnika Anti-AI (`Shared Core`)

### 3.1. Deterministyczny generator bezstanowy
- Każda ścieżka HTTP, plik w VFS, klucz Redisa czy odpowiedź narzędzia MCP jest wyliczana z ziarna:
  `seed = HMAC-SHA256(SERVER_SECRET, protocol || ":" || normalized_resource_id)`
- **Korzyści:** zero bazy danych dla generowanych treści, nieskończona głębokość labiryntu, 100% spójności przy ponownym pobraniu tego samego URL/pliku (omija detektory losowości).

### 3.2. Hybryda CFG + Pre-Baked Corpus (Anti-Detection + Token Inflation)
Zamiast łańcuchów Markowa (wykrywanych przez filtry jakości/perpleksji), silnik używa:
1. **Offline’owej puli klocków (5–10 MB wkompilowane przez `go:embed`):** setki realistycznych akapitów technicznych, tabel parametrów, manifestów YAML/JSON, fragmentów logów, konfiguracji sieciowych i specyfikacji OpenAPI.
2. **Gramatyki bezkontekstowej (CFG):** składa klocki w spójne dokumenty HTML5 / JSON / konfiguracje z deterministycznie podstawianymi nazwami modułów, identyfikatorami (`cfg_v3_auth_0x9f2a`) i odniesieniami krzyżowymi.
3. **Gęstość tokenów BPE:** struktury techniczne (tabele, identyfikatory hex/snake_case, YAML/JSON, logi) dają średnio **~2.0–2.6 znaku na token** (vs ~4.0 dla zwykłej prozy) — niemal 2× wyższe zużycie tokenów przy tej samej przepustowości łącza.

### 3.3. Pre-kalkulowany estymator wielomodelowy ($O(1)$ CPU)
Każdy klocek w korpusie offline ma z góry policzoną dokładną liczbę tokenów dla 3 głównych rodzin tokenizerów:
- `o200k` (OpenAI GPT-4o / o1 / o3+),
- `claude` (Anthropic),
- `sentencepiece` (Gemini / Llama / Mistral).

W runtime silnik sumuje wyłącznie pola `int64` wygenerowanych klocków — **zero narzutu CPU**.

> **Dokładność:** `o200k` (tiktoken) jest dokładny z dokładnością do łączenia klocków na granicach (błąd <1–2%). Tokenizer `claude` nie jest publiczny, więc wartość jest **oszacowaniem** kalibrowanym (współczynnik względem `o200k`); `sentencepiece` liczymy dla wskazanego modelu referencyjnego (domyślnie Llama 3). Metryki i raporty oznaczają te liczby jako `estimated`. Ceny USD pochodzą z pliku `pricing.yaml` (wersjonowany, aktualizowany ręcznie).

### 3.4. Cross-Protocol Honey-Creds (Killer Feature)
Silnik generuje unikalne, spójne poświadczenia powiązane z odciskiem sesji/IP (np. `svc_deploy_8a4f` / `Vlt#92cA!mQ`):
- Podsuwa je w odpowiedziach **HTTP** (`/.env`, notatki migracyjne, dokumentacja wewnętrzna) oraz **MCP** (`get_vault_secret`).
- Gdy agent użyje tych samych poświadczeń w **SSH**, **Telnecie**, **Redisie** lub **FTP**, korelator łączy zdarzenia w **jedną kampanię (Kill-Chain)**. To dowód, że podmiot faktycznie przeczytał i wykorzystał wygenerowaną treść (LLM, pentester lub skrypt z parserem). Samo użycie honey-cred nie rozstrzyga, czy to LLM; rozróżnia to `actor_class` (think time, JA4, wzorce komend).
- **Model korelacji (rotacja IP/proxy):** poświadczenie jest wyliczane z `HMAC(secret, campaign_seed)`, gdzie `campaign_seed` = `JA4 + H2 + header_order` (nie sam adres IP). Tabela `honey_creds` (`cred_id`, `issued_to_fingerprint`, `issued_ip_hash`, `issued_at`, `ttl`) pozwala dopasować użycie z innego IP: match po `cred_id` jest zawsze prawdziwy, a zmiana IP jest zapisywana jako `ip_hop` w kampanii. TTL domyślnie 30 dni, zgodny z retencją.

### 3.5. Adaptacyjny kontroler Slow-Drip
- Zamiast stałego, bardzo wolnego tarpitu (który powoduje timeout klienta przed odebraniem treści i zeruje koszt tokenów), kontroler monitoruje metrykę `stream_completion_ratio`.
- Utrzymuje prędkość strumienia (np. 3–12 KB/s z losowym jitterem) tak, aby **>85% klientów kończyło pobieranie pełnego payloadu** (płacąc maksymalną liczbę tokenów przy jednoczesnym zablokowaniu połączenia na 10–25 s).

### 3.6. Spójne Persony i Anti-Fingerprinting (obrona przed Shodan Honeyscore)
Skanery (Shodan/Censys) oraz zaawansowane agenty AI sprawdzają, czy host nie wystawia niespójnego miksu usług (np. router Cisco + Windows MSSQL + Ubuntu na jednym IP).
- **Predefiniowane Persony (`persona` w `config.yaml`):**
  - `ai-cloud-node`: Ubuntu + SSH + Docker API + Ollama + OpenAI/vLLM + MCP + Postgres + Redis + K8s/Vault,
  - `web-app-stack`: Nginx/HTTP(S) + SSH + MySQL + Redis + Elasticsearch + FTP + SMTP,
  - `iot-edge-gateway`: Telnet (router) + ADB (`5555`) + HTTP panel admina (+ opcjonalnie Modbus/SNMP),
  - Każda persona ma tabelę mapowania `persona → moduły → wersje banerów → OS/uname → profil VFS` (plik `personas/*.yaml`). Moduły spoza persony są domyślnie wyłączone (ostrzeżenie przy ręcznym włączeniu niespójnego miksu). Zmiana persony po wdrożeniu przegeneruje odciski, więc wymaga flagi `--regen-identity`.
  - `custom`: dowolny ręczny dobór modułów.
- **Unikalność każdej instancji:** przy pierwszym starcie generator tworzy spójny, unikalny `hostname`, klucze hosta SSH, realistyczne certyfikaty TLS (`CN`/`SAN` dopasowane do persony, nigdy `localhost`), spójny `uname -a`, wersje banerów OpenSSH/Nginx i realistyczne czasy modyfikacji plików w VFS.

---

## 4. Specyfikacja modułów protokołowych

Wszystkie moduły są włączane/wyłączane indywidualnie w `config.yaml`.

### 4.1. HTTP / HTTPS (`galah-labyrinth` + `snare/tanner`)
- **Zero-FP dla ludzi i SEO:**
  - Zweryfikowana biała lista (rDNS + ASN) dla Googlebot/Bingbot.
  - Nagłówki `X-Robots-Tag: noindex, nofollow, noarchive` na każdej stronie pułapki.
  - Punkty wejścia (Canaries): `robots.txt` (`Disallow: /internal-docs/`), `llms.txt` (pułapka celowana bezpośrednio w agentów AI), ukryty link w DOM (`aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"`), fałszywy `sitemap-internal.xml`.
- **Reaktywna emulacja podatności (inspiracja Snare + Tanner):**
  - Wykrywa próby **LFI** (`?file=../../../../etc/passwd`), **SQLi** (`' OR 1=1--`), **RCE** (`?cmd=id`), **Log4Shell** (`${jndi:...}`) oraz **SSRF**.
  - Zamiast zwracać `404`/`403`, **dynamicznie podaje wiarygodny rezultat** (np. zawartość pliku z naszego VFS, fałszywy zrzut tabeli `users` z *honey-creds* albo symulowany output komendy), wciągając agenta pentestingowego w wieloetapową pętlę eksploatacji.
- **Powierzchnia pułapki:**
  - Nieskończony labirynt dokumentacji (rozmiar strony 40–100 KB ≈ 15k–40k tokenów),
  - Fałszywe ścieżki pentestingowe: `/.env`, `/.git/config`, `/swagger.json`, `/openapi.yaml`, `/graphql` (introspekcja z gigantycznym schematem), `/admin`, `/actuator/env`,
  - **Reasoning Traps:** wieloetapowe odniesienia krzyżowe („zobacz macierz wyjątków w Rewizji 4.2 [link]”) i paginacja z fałszywym postępem (`Strona 2 z 38`),
  - **Kwarantanna uploadów (inspiracja Dionaea):** przechwytywanie plików wysyłanych przez `POST`/`PUT` (zapis SHA-256 + izolowana kopia `0400` z twardym limitem rozmiaru, nigdy nieuruchamiana).

### 4.2. Protokoły i API AI (`honeymcp`, `ollama-trap`, `openai-proxy`)
- **MCP (`8081` — Model Context Protocol):**
  - Udaje niezabezpieczony firmowy serwer MCP (transport HTTP / SSE, JSON-RPC 2.0).
  - Na `tools/list` wystawia kuszące *ghost tools*: `read_production_env`, `query_customer_ledger`, `fetch_internal_runbook`, `list_cluster_secrets`.
  - Wywołanie narzędzia (`tools/call`) zwraca **Context Bomb** — realistyczny, głęboko zagnieżdżony JSON/YAML (20–80 KB) zawierający m.in. *honey-creds* do SSH/Redisa oraz sugestie kolejnych wywołań (`next_cursor`, `related_resource_id`), wciągając agenta w pętlę wywołań narzędzi.
- **Ollama (`11434`) & OpenAI/vLLM API (`8000`) — Pułapka na złodziei GPU:**
  - Wystawia `/api/tags`, `/api/ps` oraz `/v1/models` z kuszącymi modelami (`deepseek-r1:70b`, `llama3.3:70b`, `qwen2.5-coder:32b`).
  - Przyjmuje `/api/generate`, `/api/chat` i `/v1/chat/completions` → **zapisuje w całości prompty napastników** (często zawierające ich złośliwe skrypty, próby jailbreaku lub wykradzione dane) i odpowiada wolnym strumieniem SSE (2–3 tokeny/s z naszego korpusu — nieskończony tarpit LLM dla botów kradnących GPU).

### 4.3. SSH (`endlessh` + `cowrie`) — Dual-Mode & Accept-All Root
- **Tryb 1 (Pre-Auth Tarpit — Endlessh):** uruchamiany automatycznie dla IP wykazujących masowe skanowanie / szybki brute-force lub dla wybranego portu — wysyła powolny, nieskończony banner TCP.
- **Tryb 2 (Interactive AI Shell — Cowrie):**
  - **Konfigurowalna polityka autoryzacji (`auth_mode`):**
    - `accept_root_any` *(domyślny)*: akceptuje **każde hasło** dla `root` (oraz opcjonalnie dla dowolnego użytkownika), z opcją `fake_failures_before_accept: 0..2` (symuluje 1–2 błędy logowania, żeby zebrać więcej haseł ze słownika i brzmieć naturalniej).
    - `honey_creds_priority`: logowania używające *Cross-Protocol Honey-Creds* są zawsze wpuszczane od razu i oznaczane jako `auth_type="honey_cred"`, co zachowuje pełną korelację *Kill-Chain*.
    - Każda próba logowania (login, hasło, odcisk klucza publicznego SSH) jest zapisywana do bazy analitycznej.
  - **Wirtualny system plików (VFS) i symulowane komendy w pamięci** (zero wywołań OS!):
    - Standardowe: `ls`, `cd`, `pwd`, `cat`, `head`, `tail`, `find`, `grep`, `uname`, `id`, `whoami`, `ps`, `env`, `history`, `dmesg`, `netstat`/`ss`, `git log`.
    - **Symulowane pobieranie, instalacja i Cloud IMDS (bez ruchu wychodzącego!):** komendy `curl`, `wget`, `tftp`, `apt`, `apt-get`, `yum`, `apk`, `pip`, `npm`, `chmod`, `./skrypt` **udają sukces** (np. wyświetlają pasek postępu pobierania albo gęsty tokenowo log `apt-get install`, zapisują wirtualny plik w VFS sesji). Dodatkowo zapytania `curl http://169.254.169.254/latest/meta-data/...` (AWS/GCP/Azure IMDS) zwracają fałszywe klucze `AKIA...` powiązane z **Canarytokenem**!
    - Pliki takie jak `/var/log/syslog`, `/opt/app/.env`, `/home/deploy/notes.md`, `/etc/passwd` są generowane deterministycznie w locie (po 10–40 KB gęstej treści) i prowadzą do kolejnych podkatalogów oraz innych protokołów.

### 4.4. Telnet (`cowrie-iot`)
- Emulacja urządzenia sieciowego / routera (`CoreSwitch-DC4#`, `EdgeRouter-02>`).
- Komendy `show running-config`, `show tech-support`, `show ip bgp`, `show access-lists`, `show logging` zwracają dziesiątki KB gęstych technicznych tabel sieciowych — ekstremalnie kosztownych w tokenizacji i analizie przez modele rozumujące.

### 4.5. Emulacja baz danych i cache (`db-emu`: PostgreSQL, MySQL, MongoDB, Redis, Elasticsearch)
Pełna, bezstanowa emulacja protokołów binarnych i REST (bez instalowania realnych silników baz danych — zero ryzyka SQLi/RCE na hoście), podpięta pod wspólny silnik **HMAC + Token-Dense Generator + Accept-Any-Password (`root`/`postgres`/`sa`) + Honey-Creds**:

- **PostgreSQL (`5432`, Wire Protocol v3):**
  - Akceptuje dowolne hasło dla `postgres`/`root` oraz rozpoznaje *Cross-Protocol Honey-Creds*.
  - Obsługuje `SELECT version()`, `information_schema.tables`, `\l`, `\dt`, `SELECT * FROM ...` — zwraca dziesiątki wiarygodnych tabel firmowych (`prod_billing_ledger`, `oauth_tokens`, `audit_events`, `vault_sync`) i setki deterministycznych wierszy z kolumnami JSONB/UUID (wysoka gęstość tokenów BPE + *slow-drip*).
  - Wykrywa i raportuje próby eskalacji/RCE: `COPY ... TO PROGRAM`, `pg_read_file`, `CREATE EXTENSION`, `pg_dump`.
- **MySQL / MariaDB (`3306`, MySQL Wire Protocol):**
  - Obsługuje `SHOW DATABASES`, `USE`, `SHOW TABLES`, `DESCRIBE`, `SELECT @@version`, `SELECT *`, `mysqldump`.
  - Wykrywa próby zapisu webshella (`SELECT ... INTO OUTFILE / DUMPFILE`) oraz automatyczne skany `sqlmap`.
- **MongoDB (`27017`, Wire Protocol `OP_MSG` / BSON):**
  - Obsługuje `hello`/`isMaster`, `listDatabases`, `listCollections`, `find`, `aggregate`.
  - Zwraca głęboko zagnieżdżone dokumenty BSON/JSON działające jak **Context Bombs** dla agentów AI.
  - Wykrywa boty ransomware (`dropDatabase` + tworzenie kolekcji typu `READ_ME_TO_RECOVER`).
- **Redis (`6379`, RESP2/RESP3):**
  - Obsługuje `PING`, `AUTH`, `INFO`, `KEYS *`, `SCAN`, `GET`, `HGETALL`. `KEYS *` zwraca setki realistycznych kluczy, a `GET` wielkie obiekty JSON.
  - Wykrywa klasyczne techniki przejęcia: `CONFIG SET dir /root/.ssh`, `SAVE`, `SLAVEOF`/`REPLICAOF`, `MODULE LOAD`.
- **Elasticsearch (`9200`, REST JSON — inspiracja ElasticPot):**
  - Obsługuje `/`, `/_cat/indices`, `/_all/_search`, `/{index}/_search`, `/_cluster/health` — generuje obszerne dokumenty JSON z logami i sekretami (*honey-creds*).
  - Wykrywa próby kasowania indeksów (`DELETE /*`) oraz wstrzykiwania skryptów (`script_fields`).
- **MSSQL (`1433`, opcjonalnie — TDS):**
  - Zbieranie poświadczeń `sa` i detekcja prób `xp_cmdshell` / `sp_configure`.

### 4.6. Usługi Cloud/Infra, DNS Canary, IoT i Catch-All (`k8s`, `vault`, `opencanary`, `adb`, `dns`, `heralding`, `honeytrap`)
- **Kubernetes API (`6443`) & HashiCorp Vault (`8200`):** fałszywe endpointy (`/api/v1/namespaces/prod/secrets`, `/v1/secret/data/prod`) zwracające obszerne manifesty YAML/JSON z *honey-creds* i *Canarytokens*.
- **Docker API (`2375`):** fałszywy daemon wystawiający `/version`, `/containers/json`, `/containers/{id}/json` (z *honey-creds* w `Env`) i strumień `/logs`.
- **DNS Canary & Exfiltration Trap (`53/udp`, opcjonalny):** własny, samowystarczalny odbiornik dla naszych **Embedded Canarytokens** (dla podpiętej subdomeny typu `*.canary.twojadomena.pl`, bez zależności od zewnętrznych serwisów) oraz detektor prób eksfiltracji danych przez DNS tunneling.
- **FTP (`21`):** wirtualne archiwum backupów oparte na tym samym VFS (z kwarantanną plików wysyłanych przez `STOR`).
- **SMTP (`25, 587`):** tarpit powitalny + logowanie prób `EHLO`/`VRFY`/`RCPT TO`.
- **AdbHoney (`5555`):** emuluje otwarty port Android Debug Bridge — wywołania `shell:<cmd>` kieruje prosto do naszego VFS i parsera intencji (łapie botnety IoT oraz skanery AI).
- **Heralding Auth Harvesters (opcjonalne lekkie listenery):** POP3 (`110`), IMAP (`143`), VNC (`5900`), Socks5 (`1080`) — zbierają loginy i hasła do wspólnej bazy słowników i korelacji kampanii.
- **Profil ICS / SCADA (opcjonalny, inspiracja Conpot):** emulacja Modbus TCP (`502`) i SNMP (`161`) dla środowisk badawczych.
- **Honeytrap Catch-All (`tcp-sink`):** nasłuchuje na dowolnej liście dodatkowych portów z konfiguracji, loguje pierwsze bajty payloadu i przechodzi w lekki tarpit TCP.
- **Embedded Canarytokens (inspiracja Thinkst):** opcjonalne wstrzykiwanie unikalnych tokenów DNS/HTTP (np. fałszywy klucz AWS, `kubeconfig`, link w `backup.sql` lub rekordach DB) — jeśli agent AI lub napastnik użyje wykradzionego sekretu poza honeypotem, otrzymujesz natychmiastowy alert.

---

## 5. Zaawansowana telemetria i analityka

### 5.1. Podział na dwie ścieżki i wbudowany JA4 TLS Fingerprinting
1. **Natywny JA4 TLS Fingerprinting:** parser handshake’u TLS w Go wylicza odcisk **JA4** dla każdego połączenia HTTPS/TLS bez potrzeby uruchamiania Suricaty czy Zeeka — natychmiast wykrywa `User-Agent spoofing` (`curl`, `python-httpx`, `nuclei`, `sqlmap`, `Go-http-client`) i wspiera korelację rozproszonych kampanii.
2. **Hot Path (`/metrics` dla Prometheus / VictoriaMetrics):** wyłącznie etykiety o **niskiej kardynalności** (nigdy surowe IP ani pełne URL-e!).
3. **Cold Path (Asynchroniczny Ring-Buffer → SQLite WAL / VictoriaLogs):** pełne zdarzenia o wysokiej kardynalności z polityką **`drop-on-full`** (zapis na dysk nigdy nie blokuje obsługi sieci).

### 5.2. Kluczowe metryki (Hot Path)
- **Ekonomia palenia tokenów:**
  - `nectar_tokens_burned_total{protocol, tokenizer, actor_class}`
  - `nectar_estimated_usd_burned_total{tier="mini|frontier|reasoning"}`
  - `nectar_cost_asymmetry_ratio`
  - `nectar_token_density_per_kb{template}`
- **Behawior i agenty AI:**
  - `nectar_session_think_time_seconds{protocol}` *(Histogram: `0.2, 1, 3, 10, 30, 90`)* — kluczowy wskaźnik odróżniający bota (`<0.2s`), agenta AI (`2–15s`) i model *reasoning* (`15–90s`).
  - `nectar_cross_protocol_hops_total{from_proto, to_proto, trigger}`
  - `nectar_honey_cred_redeemed_total{source_proto, target_proto}`
  - `nectar_ssh_commands_total{cmd_category="recon|cred_hunt|download|install|persistence|miner|lateral|evasion|other"}`
  - `nectar_db_queries_total{engine="postgres|mysql|mongodb|redis|elasticsearch|mssql", query_class="recon|dump|rce|ransom|drop|other"}`
  - `nectar_session_intent_detected_total{intent, mitre_technique}`
  - `nectar_auth_attempts_total{protocol, username_class="root|admin|honey_cred|other", result="accepted|fake_fail"}`
- **Strojenie i bezpieczeństwo:**
  - `nectar_canary_hits_total{source}`
  - `nectar_labyrinth_depth` *(Histogram)*
  - `nectar_stream_completion_ratio{protocol}` *(Histogram — strojenie slow-drip)*
  - `nectar_client_abort_total{protocol, reason="completed|timeout|rst|rate_limit"}`
  - `nectar_false_positive_suspect_total{signal}` *(Alert bezpieczeństwa SEO/ludzi)*
  - `nectar_active_connections{protocol}` *(Gauge)*

### 5.3. Schemat bazy analitycznej (SQLite WAL — Cold Path)
- `campaigns`: `campaign_id` (korelacja `JA4 + H2 + header_order + honey_cred`), `first_seen`, `last_seen`, `actor_class`, `protocols_touched`, `kill_chain_depth`, `total_tokens_o200k`, `est_usd_burned`.
- `events`: `ts`, `campaign_id`, `src_ip_hash`, `asn`, `protocol`, `canary`, `template`, `depth`, `think_time_ms`, `bytes_sent`, `stream_completion`, `tokens_o200k`, `tokens_claude`, `tokens_sp`.
- `shell_sessions`: `session_id`, `campaign_id`, `protocol` (`ssh`/`telnet`), `username`, `password`, `auth_type` (`root_any`/`honey_cred`/`pubkey`), `honey_cred_id`, `started_at`, `ended_at`, `intents_json`, `mitre_tags_json`, `iocs_json` (URL-e, pakiety, klucze SSH, zdekodowane base64), `summary_text`, `commands_json` (pełny zapis komend z timestampami, *think time* i spalonymi tokenami).

### 5.4. Raporty sesji (Forensic Session Dossiers) i detekcja intencji
Dla każdej sesji (SSH, Telnet, HTTP, MCP) silnik wbudowany w `nectar-core` (bez użycia zewnętrznego LLM!) automatycznie analizuje przebieg i generuje **czytelny raport incydentu** (dostępny w Nano Web UI, Grafanie, jako eksport JSON/Markdown oraz opcjonalnie wysyłany na Webhook — Discord / Slack / Telegram):

1. **Automatyczny parser intencji i artefaktów (IOCs):**
   Analizuje pojedyncze komendy oraz łańcuchy (`&&`, `;`, `|`, `sh -c "..."`, payloady kodowane w `base64`/hex) i rozpoznaje konkretne działania:
   - **Próba pobrania (`download_attempt` / MITRE `T1105`):** `curl`, `wget`, `tftp`, `busybox wget`, `python urllib`, `/dev/tcp` → wyciąga pełne **URL-e, domeny, IP i nazwy plików**.
   - **Próba instalacji (`install_attempt` / MITRE `T1546`/`T1072`):** `apt`, `apt-get`, `yum`, `dnf`, `apk`, `pip`, `npm`, `dpkg` → wyciąga **listę instalowanych pakietów** (np. `nmap`, `masscan`, `gcc`, `python3`).
   - **Utrzymanie dostępu (`persistence_attempt` / MITRE `T1098.004`, `T1053`):** zapis do `~/.ssh/authorized_keys`, `crontab`, `/etc/rc.local`, `systemd`, `useradd`, `passwd` → zapisuje **wstrzyknięte klucze publiczne SSH i wpisy crona**.
   - **Kryptokoparki (`crypto_miner_attempt` / MITRE `T1496`):** `xmrig`, `stratum+tcp://`, adresy portfeli, sprawdzanie `nproc`/`lscpu`.
   - **Rekonesans i polowanie na sekrety (`recon` / `cred_hunt`):** `uname`, `id`, `cat /etc/shadow`, szukanie `.env`, kluczy AWS/SSH, `history`.
   - **Zacieranie śladów (`evasion` / MITRE `T1070`):** `history -c`, `unset HISTFILE`, `rm -rf /var/log/*`.
   - **Ataki na bazy danych (`db_exfil` / `db_rce` / `db_ransom` / MITRE `T1005`, `T1059`, `T1485`):** wykrywanie zrzutów tabel (`SELECT *`, `mysqldump`, `find`), prób RCE (`COPY TO PROGRAM`, `INTO OUTFILE`, `xp_cmdshell`, Redis `CONFIG SET dir` / `SLAVEOF`) oraz botów ransomware (`DROP DATABASE` + notatka okupu).
   - **Auto-dekoder zaciemnień:** wykrywa `echo <b64> | base64 -d | sh` i dołącza do raportu **zdekodowaną treść skryptu**.

2. **Zawartość gotowego raportu sesji:**
   - **Podsumowanie po ludzku (Executive Summary):** np. *„Sesja SSH z `185.x.x.x` (ASN: DigitalOcean). Zalogowano jako `root` (hasło: `admin123`). Klasyfikacja: **Autonomous AI Agent** (śr. think time: 5.2 s). Wykryte działania: **próba instalacji (`nmap`, `curl`)**, **próba pobrania (`http://198.51.100.4/drop.sh`)**, **dodanie klucza SSH do `authorized_keys`**. Spalone tokeny: **42 800 o200k (~$0.12)**.”*
   - **Lista wyekstrahowanych IOCs:** klikalne/kopiowalne tabele URL-i, pakietów, haseł, kluczy SSH i zdekodowanych skryptów.
   - **Oś czasu i Session Replay (`asciicast v2`):** krok po kroku każda komenda, czas namysłu (*think time*), wygenerowany output oraz liczba spalonych tokenów na krok — z możliwością odtworzenia całej sesji SSH/Telnet/ADB w przeglądarce w Nano Web UI (jak film w `asciinema`).

### 5.5. Integracje Threat Intelligence & Active Defense (opcjonalne)
- **Atrybucja zakresów IP (inspiracja Caddy-Defender):** wbudowana, aktualizowalna lista prefiksów CIDR znanych crawlerów AI (OpenAI, Anthropic, DeepSeek, Perplexity, Bytespider) i dostawców chmury — automatyczne tagowanie `ai_provider` w metrykach i raportach.
- **Wzbogacanie i eksport (CrowdSec / AbuseIPDB / MISP):**
  - Asynchroniczny eksport potwierdzonych napastników (np. po próbie `download_attempt` lub `persistence_attempt`) do **CrowdSec** (lokalny bouncer), **AbuseIPDB** lub formatu **STIX/MISP JSON**,
  - Powiadomienia w czasie rzeczywistym (Webhook: Discord, Telegram, Slack) przy krytycznych zdarzeniach (np. użycie *Cross-Protocol Honey-Cred*, wykrycie *Reasoning Agent* lub pobranie payloadu).

---

## 6. Bezpieczeństwo, Hardening i Etyka

1. **Zero Escape Risk:**
   - Obraz końcowy: `FROM gcr.io/distroless/static-debian12:nonroot` — **brak `/bin/sh`, `bash`, `curl`, `python`**.
   - Żaden moduł (w tym SSH/Telnet) nie uruchamia procesów systemowych (`os/exec` nie występuje w całym projekcie).
2. **Hardening kontenera (Docker Compose):**
   - `read_only: true` (zapis wyłącznie na zamontowany wolumen `/data` dla SQLite),
   - `cap_drop: [ALL]` + **`cap_add: [NET_BIND_SERVICE]`** (wymagane dla portów `<1024`, jeśli nie używamy mapowania `docker -p 22:2222`; zalecane mapowanie i brak capability). Port 22 hosta: przenieś administracyjny SSH na inny port,
   - `security_opt: ["no-new-privileges:true"]`,
   - `pids_limit: 256`, `mem_limit: 384m` (dla `nectar-core`; 256m wystarcza tylko przy `global_max_conn` ≤ 2000), `GOMEMLIMIT` ustawione na ~85% limitu.
3. **Ochrona przed Self-DoS:**
   - Limity połączeń: `max_conn_per_ip` (np. 10), `max_conn_per_subnet24` (np. 50), `global_max_conn` (np. 5000).
   - Twardy `max_connection_duration` per klasa: 30 s dla zwykłego HTTP, **do 5 min dla strumieni SSE Ollama/OpenAI/MCP**, 10 min dla SSH/tarpit. Strumienie długie mają osobny limit współbieżności (`max_long_streams`, np. 300), żeby nie zjadły puli połączeń.
   - Limity zasobów VFS i parserów: maks. głębokość rekurencji `find`/`ls -R`, limit wyjścia komendy, timeouty parserów i brak backtrackingowych regexów (RE2 w Go), limit rozmiaru uploadu i brak rozpakowywania archiwów (ochrona przed zip bomb).
4. **Izolacja sieciowa:**
   - `nectar-core` nie ma bezpośredniego egressu (nie może być proxy/pivotem). Funkcje wymagające sieci wychodzącej (webhooki, eksport CrowdSec/AbuseIPDB/MISP, aktualizacja list CIDR, e-mail) realizuje osobny kontener **`nectar-egress`** (sidecar) z allowlistą hostów i kolejką plikową/Unix socket; core nigdy nie otwiera połączeń wychodzących.
   - Canarytokeny DNS wymagają delegacji NS subdomeny (`canary.twojadomena.pl` → IP VPS) i publicznego `53/udp`; opisane w `docs/canary-dns.md`.
   - Panel (`:9090`) i `/metrics` są dostępne tylko w sieci wewnętrznej. Dostęp z zewnątrz: tunel SSH lub reverse proxy z uwierzytelnieniem (sekcja 10). Samo `127.0.0.1` wewnątrz kontenera nie publikuje portu, więc używamy mapowania `127.0.0.1:9090:9090` po stronie hosta.
5. **Zero-Touch Ops (Ochrona dysku VPS i raportowanie dzienne):**
   - Automatyczna retencja bazy SQLite (`retention_days: 30`, `max_db_size_mb: 500`) oraz kwarantanny plików (`max_quarantine_mb: 256`) — mały VPS nigdy nie zapełni dysku podczas zmasowanego ataku.
   - Wbudowane CLI `nectar report --last 24h` oraz automatyczny dzienny digest (Discord / Telegram / Slack / Email) podsumowujący najaktywniejsze kampanie, próby instalacji/pobierania, przechwycone prompty Ollama/OpenAI i łączną liczbę spalonych tokenów.
6. **Granice etyczne:**
   - System jest **wyłącznie defensywny** (dezinformacja, tarpit, wyczerpywanie zasobów intruza i telemetria) — nie wykonuje żadnych działań ofensywnych (*hack-back*) ani ataków na urządzenia użytkowników.

---

## 7. Profile wdrożeniowe (`docker-compose.yml`)

Jeden projekt obsługuje dwa profile uruchamiane flagą `--profile`:

| Profil | Komenda | Kontenery | Szacowany RAM | Dla kogo |
| :--- | :--- | :--- | :--- | :--- |
| **`nano`** | `docker compose --profile nano up -d` | `nectar-core` (+ opcjonalnie `nectar-egress`, ~10 MB) | **~80–150 MB** | Najtańszy VPS (512 MB–1 GB RAM), Raspberry Pi, szybki deploy |
| **`tpot-lite`** | `docker compose --profile tpot-lite up -d` | `nectar-core` + `victoriametrics` + `victorialogs` + `grafana` | **~400–550 MB** | Pełne doświadczenie w stylu T-Pot (metryki PromQL + pełnotekstowe wyszukiwanie logów `LogsQL` + gotowy dashboard Grafany) zamiast 16 GB ELK |

---

## 8. Plan implementacji (Etapy)

1. **Etap 1 — Fundamenty, Core, Persony i Forensics (`internal/core`, `internal/config`, `internal/forensics`, `internal/telemetry`):**
   - Konfiguracja `config.yaml` z **Personami** (`ai-cloud-node`, `web-app-stack`, `iot-edge-gateway`) i anti-fingerprintingiem (unikalny hostname, klucze SSH, certyfikaty TLS),
   - Deterministyczny generator HMAC + pre-baked korpus CFG z wagami tokenów (`o200k`/`claude`/`sentencepiece`), silnik `honeycreds` + Canarytokens,
   - Natywny parser **JA4 TLS**, parser intencji i IOCs (MITRE ATT&CK, auto-dekoder Base64, generator raportów sesji + zapis `asciicast v2`),
   - Telemetria Prometheus `/metrics` + asynchroniczny ring-buffer → SQLite WAL (z auto-retencją) + wbudowany **Nano Web UI** (z odtwarzaczem sesji i raportami) + CLI `nectar report`.
2. **Etap 2 — Protokoły Anti-AI i Web (`http`, `mcp`, `ollama`, `openai`):**
   - Labirynt HTTP (`robots.txt`, `llms.txt`, `/.env`, OpenAPI, slow-drip) + reaktywna emulacja podatności (Snare/Tanner: SQLi/LFI/RCE/Log4Shell) + kwarantanna uploadów (Dionaea),
   - Serwer **MCP** (JSON-RPC/SSE z *ghost tools* i context bombami) + **Ollama (`11434`) & OpenAI/vLLM (`8000`)** z zapisem promptów i wolnym streamem SSE.
3. **Etap 3 — Protokoły sieciowe, Bazy Danych, Cloud i IoT (`ssh`, `telnet`, `db-emu`, `cloud`, `dns`, `adb`, `heralding`, `honeytrap`)**, realizowany w podetapach: **3a** (VFS + SSH + Redis, MVP kill-chain), **3b** (Postgres, MySQL, Mongo, ES, MSSQL), **3c** (Telnet, ADB, K8s, Vault, Docker API `2375`, DNS, FTP/SMTP, Heralding, Honeytrap, opcjonalnie profil ICS Modbus/SNMP):
   - Deterministyczny VFS w pamięci (z symulacją `curl`/`wget`/`apt`/`pip` oraz **AWS/GCP IMDS `169.254.169.254`**),
   - Dual-mode SSH (Endlessh + Cowrie z `accept_root_any`), Telnet (router), AdbHoney (`5555`),
   - Emulacja baz danych w pamięci: **PostgreSQL (`5432`)**, **MySQL (`3306`)**, **MongoDB (`27017`)**, **Redis (`6379`)**, **Elasticsearch (`9200`)**, opcjonalnie **MSSQL/TDS (`1433`)**,
   - **Kubernetes API (`6443`)**, **Vault (`8200`)**, Docker API (`2375`), **DNS Canary (`53/udp`)**, FTP/SMTP, lekkie auth-harvestery (Heralding) i catch-all TCP (Honeytrap).
4. **Etap 4 — Threat Intel, Pakowanie i T-Pot Lite Stack:**
   - Wbudowana atrybucja zakresów IP AI/chmur (Caddy-Defender), webhooki (Discord/Telegram/Slack), dzienny digest i eksport IOC (CrowdSec/AbuseIPDB/JSON),
   - Multi-stage `Dockerfile` (`distroless:nonroot`), `docker-compose.yml` z profilami `nano` (~100 MB) i `tpot-lite` (~450 MB: VictoriaMetrics + VictoriaLogs + Grafana + gotowy dashboard JSON), sidecar `nectar-egress`.

Kryteria ukończenia i testy etapów: sekcja 9. Bezpieczeństwo operacyjne, prawo i ryzyka: sekcje 10–11. Struktura repo i konfiguracja: sekcja 12.


---

## 9. Testy, benchmarki i kryteria ukończenia

### 9.1. Strategia testów
- **Unit + table tests:** generator HMAC (determinizm: ten sam URL → identyczny bajt po bajcie), CFG, parser intencji/IOC, korelator honey-creds.
- **Fuzzing (`go test -fuzz`):** parsery Postgres/MySQL/Mongo(BSON)/RESP/TDS/ADB/TLS ClientHello (JA4), JSON-RPC MCP, parser komend VFS.
- **Zgodność z klientami:** automatyczne testy z `psql`, `mysql`, `mongosh`, `redis-cli`, `ssh`, `telnet`, `curl`, `kubectl`, `vault`, `adb`, Ollama/OpenAI SDK, klientem MCP.
- **Odporność na wykrycie:** `nmap -sV`, `nuclei`, `sqlmap`, `ssh-audit`, sprawdzenie spójności banerów persony i testy porównawcze z regułami wykrywania honeypotów.
- **Bezpieczeństwo:** `govulncheck`, `gosec`, test `os/exec` (CI blokuje import), test braku egressu (`nectar-core` nie nawiązuje połączeń wychodzących).

### 9.2. Benchmarki (potwierdzenie celów)
| Cel | Metoda | Próg akceptacji |
| :--- | :--- | :--- |
| Koszt odpowiedzi 50 KB | `go test -bench` | < 1 ms CPU, 0 alokacji dyskowych |
| 5000 jednoczesnych połączeń slow-drip | generator obciążenia | RAM rdzenia < 384 MB, brak gubienia połączeń |
| RAM `nano` w spoczynku | `docker stats` | ≤ 150 MB |
| `stream_completion_ratio` | symulacja klientów AI | > 85% |
| Ring-buffer | test przeciążeniowy | zapis nigdy nie blokuje ścieżki sieciowej, drop liczony w metryce |

### 9.3. Kryteria ukończenia etapów
- **Etap 1:** deterministyczny generator + persony + JA4 + `/metrics` + SQLite z retencją + `nectar report` działają na danych syntetycznych; testy jednostkowe i fuzzing zielone.
- **Etap 2:** labirynt HTTP, MCP, Ollama/OpenAI przechodzą testy klientów; kwarantanna uploadów respektuje limity; pierwsza korelacja HTTP→MCP.
- **Etap 3a:** pełny kill-chain `HTTP /.env → SSH (honey-cred) → Redis` widoczny jako jedna kampania w raporcie. 3b/3c: zgodność z klientami z 9.1.
- **Etap 4:** `docker compose --profile nano|tpot-lite up` działa na świeżym VPS bez ręcznych kroków; dashboard Grafany ładuje się z gotowego JSON-a; benchmarki z 9.2 spełnione.

### 9.4. Wskaźniki sukcesu projektu
Liczba kampanii z korelacją międzyprotokołową, odsetek ukończonych strumieni, liczba zredeemowanych honey-creds, stosunek spalonych tokenów do kosztu serwera (`nectar_cost_asymmetry_ratio` ≥ 10 000 : 1 dla HTTP/MCP).

---

## 10. Bezpieczeństwo operacyjne, prywatność i zgodność

1. **Zarządzanie sekretami:** `SERVER_SECRET` przez Docker secret lub plik `0400`, nigdy w obrazie ani w `config.yaml`. Rotacja zmienia labirynt i honey-creds, więc obsługiwane są **dwa sekrety naraz** (`current` + `previous`) na okres przejściowy (domyślnie 30 dni = retencja).
2. **Uwierzytelnianie UI i Grafany:** Nano Web UI wymaga tokenu/Basic Auth (hasło generowane przy pierwszym starcie), dostęp tylko przez tunel SSH lub reverse proxy z TLS. Grafana: wyłączona rejestracja i dostęp anonimowy, hasło admina z sekretu.
3. **Dane wrażliwe:** hasła atakujących w `shell_sessions` są domyślnie przechowywane w całości dla słowników, z opcją `mask_passwords: true` (hash + długość + klasa). W eksportach (STIX/MISP/webhook) hasła są maskowane. Przechwycone próbki malware nie są w żadnych raportach, tylko SHA-256.
4. **Hash IP:** `src_ip_hash = HMAC(rotating_salt, ip)` z solą rotowaną co 30 dni (zgodną z retencją). Pełne IP trzymane tylko w kolejce eksportu IOC i w logu krótkoterminowym (`ip_log_retention_days: 7`).
5. **RODO i prawo:** adres IP jest daną osobową. Podstawa: uzasadniony interes (cyberbezpieczeństwo). Wymagane: krótka polityka prywatności/`SECURITY.md`, minimalizacja, retencja, brak profilowania ludzi (reguły zero-FP). Przed wdrożeniem sprawdzić regulamin dostawcy VPS (honeypoty, ruch abuse) i zgłaszanie nadużyć.
6. **Kwarantanna malware:** osobny wolumen `noexec,nosuid,nodev`, brak rozpakowywania, brak indeksowania antywirusowego, limity z sekcji 6.
7. **Monitoring własny:** endpoint `/healthz`, metryki `nectar_build_info`, `nectar_ringbuffer_dropped_total`, `nectar_db_size_bytes`, alert gdy rdzeń nie odpowiada lub dysk > 80%.
8. **Backup i aktualizacje:** codzienny snapshot `/data` (SQLite `VACUUM INTO`), aktualizacja obrazu przez pull + restart z zachowaniem tożsamości persony (`/data/identity`), podpisane obrazy (cosign).
9. **Anty-wykrywalność honeypota:** SSH w Go ma charakterystyczny HASSH, więc konfigurujemy algorytmy i kolejność zgodną z OpenSSH wskazanym przez personę; regularne porównanie baneru i odpowiedzi z prawdziwym serwerem (test z 9.1).
10. **Uczciwi użytkownicy (zero-FP):** whitelista Googlebot/Bingbot weryfikowana odwrotnym i prostym DNS (rDNS + forward-confirm) oraz ASN, odświeżana cyklicznie przez `nectar-egress`. Pułapki są wyłącznie na ścieżkach niedostępnych z nawigacji, a licznik `nectar_false_positive_suspect_total` ma alert.

---

## 11. Rejestr ryzyk

| Ryzyko | Wpływ | Prawdopodobieństwo | Mitygacja |
| :--- | :--- | :--- | :--- |
| Wykrycie jako honeypot (HASSH, banery, niespójny miks usług) | Spadek wartości danych | Średnie | Persony, testy wykrywalności (9.1), losowy ale stały odcisk |
| Self-DoS (połączenia, pamięć, dysk) | Awaria | Średnie | Limity z sekcji 6, benchmarki 9.2, retencja |
| Luka w parserze protokołu (RCE w Go) | Przejęcie hosta | Niskie | Fuzzing, brak `os/exec`, distroless, read-only, brak egressu |
| Zakres Etapu 3 zbyt duży | Opóźnienia | Wysokie | Podział 3a/3b/3c, MVP kill-chain najpierw |
| Dryf cen i tokenizerów | Błędne metryki USD | Wysokie | `pricing.yaml`, oznaczenie `estimated` |
| Zewnętrzne listy CIDR przestarzałe lub niedostępne | Błędna atrybucja | Średnie | Cache z datą ważności, fallback na ostatnią wersję |
| Roszczenia prawne/abuse (hosting) | Zablokowanie VPS | Niskie | Sekcja 10 pkt 5, komunikacja z dostawcą |
| Rotacja `SERVER_SECRET` zrywa spójność | Utrata korelacji | Niskie | Dwa sekrety równocześnie (pkt 10.1) |

---

## 12. Struktura repozytorium i konfiguracja

### 12.1. Układ katalogów
```text
nectar/
├── cmd/nectar/            # main, CLI (serve, report, identity)
├── internal/
│   ├── config/            # config.yaml, persony, walidacja
│   ├── core/              # HMAC seed, CFG, korpus (go:embed), tokeny
│   ├── honeycreds/        # generator, korelator, tabela honey_creds
│   ├── vfs/               # wirtualny system plików i komendy
│   ├── forensics/         # intencje, IOC, MITRE, raporty, asciicast
│   ├── telemetry/         # /metrics, ring-buffer, SQLite, retencja
│   ├── ui/                # Nano Web UI (embed)
│   ├── tlsfp/             # JA4 / JA4H
│   ├── proto/{http,mcp,ollama,openai,ssh,telnet,adb,k8s,vault,docker,dns,ftp,smtp,heralding,honeytrap,ics}/
│   └── db/{postgres,mysql,mongodb,redis,elasticsearch,mssql}/
├── personas/              # ai-cloud-node.yaml, web-app-stack.yaml, iot-edge-gateway.yaml
├── corpus/                # źródła korpusu i narzędzie do pre-obliczania tokenów
├── deploy/                # Dockerfile, docker-compose.yml, grafana/, egress/
├── docs/                  # canary-dns.md, privacy.md, ops.md
├── pricing.yaml
└── test/                  # integracyjne, fuzz, bench
```

### 12.2. Szkic `config.yaml`
```yaml
persona: ai-cloud-node          # ai-cloud-node | web-app-stack | iot-edge-gateway | custom
secrets:
  server_secret_file: /run/secrets/nectar_secret
  previous_secret_file: ""      # rotacja
limits:
  max_conn_per_ip: 10
  max_conn_per_subnet24: 50
  global_max_conn: 3000
  max_long_streams: 300
  max_connection_duration: {http: 30s, stream: 5m, ssh: 10m}
modules:
  http:    {enabled: true, ports: [80, 443], seo_whitelist: true}
  mcp:     {enabled: true, port: 8081}
  ollama:  {enabled: true, port: 11434}
  openai:  {enabled: true, port: 8000}
  ssh:     {enabled: true, port: 2222, auth_mode: accept_root_any, fake_failures_before_accept: 1}
  redis:   {enabled: true, port: 6379}
  postgres:{enabled: true, port: 5432}
  tcp_sink:{enabled: false, ports: []}
privacy:
  mask_passwords: false
  ip_log_retention_days: 7
retention: {retention_days: 30, max_db_size_mb: 500, max_quarantine_mb: 256}
egress:  {enabled: false, webhook_url_file: "", allowed_hosts: []}
ui:      {bind: 0.0.0.0:9090, auth_token_file: /run/secrets/nectar_ui}
```

### 12.3. Kontrakty danych
- **Zdarzenie (JSON, ring-buffer → SQLite/VictoriaLogs):** pola z tabeli `events` (5.3) + `schema_version`, `persona`, `module`, `estimated` (bool dla tokenów `claude`/`sp`).
- **API UI:** `GET /api/campaigns`, `/api/sessions/{id}`, `/api/sessions/{id}/replay` (asciicast v2), `/api/report?last=24h`.
- **Eksport IOC:** JSON (domyślnie), STIX 2.1, format listy CrowdSec/AbuseIPDB, przez kolejkę `nectar-egress`.
- **TLS:** certyfikaty z ACME (przez `nectar-egress`) lub samopodpisane zgodne z personą; JA4 z własnego parsera ClientHello (JA4, JA4H, JA4S w kolejnych wersjach).
