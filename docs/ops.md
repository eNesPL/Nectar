# Podręcznik operacyjny — Nectar (`docs/ops.md`)

Praktyczny przewodnik wdrożenia, utrzymania, backupu i monitorowania instancji **Nectar**.

---

## 1. Przygotowanie hosta i wdrożenie (Docker Compose)

1. **Przenieś administracyjny SSH** z portu `22` na inny (np. `22022`), aby zwolnić port `22` dla mapowania `22:2222` (bez `CAP_NET_BIND_SERVICE`).
2. **Utwórz katalog i sekrety:**
   ```bash
   mkdir -p deploy/secrets
   openssl rand -hex 32 > deploy/secrets/nectar_secret
   openssl rand -hex 24 > deploy/secrets/nectar_ui
   openssl rand -base64 24 > deploy/secrets/grafana_admin_password
   chmod 0400 deploy/secrets/*
   sudo chown 65532:65532 deploy/secrets/nectar_secret deploy/secrets/nectar_ui
   sudo chown 472:472 deploy/secrets/grafana_admin_password
   ```
3. **(Zalecane) Kwarantanna z `noexec,nosuid,nodev`:**
   Na hoście Linux utwórz osobny katalog lub obraz loopback zamontowany z opcjami `noexec,nosuid,nodev` (np. `/srv/nectar/quarantine`) i odkomentuj `driver_opts` w sekcji `volumes.nectar_quarantine` w [`deploy/docker-compose.yml`](../deploy/docker-compose.yml).
4. **Uruchom wybrany profil:**
   ```bash
   # Lekki profil (1 kontener)
   docker compose -f deploy/docker-compose.yml --profile nano up -d --build

   # Pełny profil T-Pot Lite (4 kontenery)
   docker compose -f deploy/docker-compose.yml --profile tpot-lite up -d --build
   ```
5. **Uwaga o sieci `internal: true` i publikowaniu portów:**
   `nectar_internal` ma ustawione `internal: true`, aby zablokować egress z `nectar-core`. W niektórych wersjach Docker Engine na Linuxie iptables blokuje wówczas również ruch przychodzący DNAT do portów opublikowanych w `ports:`. Jeśli testy połączenia z zewnątrz nie docierają do kontenera, sprawdź reguły `iptables`/`nftables` i wymuś blokadę egressu w łańcuchu `DOCKER-USER` na firewallu hosta.

---

## 2. Dostęp do Nano Web UI i Grafany (tunel SSH)

Porty zarządzające (`9090` dla Nectar UI/metrics oraz `3000` dla Grafany) są publikowane **wyłącznie na `127.0.0.1`**. Nigdy nie wystawiaj ich bezpośrednio w internecie bez TLS i uwierzytelniania.

```bash
ssh -L 9090:127.0.0.1:9090 -L 3000:127.0.0.1:3000 user@twoj-vps
```

- **Nano Web UI:** `http://127.0.0.1:9090` (token z `deploy/secrets/nectar_ui`),
- **Grafana:** `http://127.0.0.1:3000` (użytkownik `admin`, hasło z `deploy/secrets/grafana_admin_password`).

---

## 3. Rotacja `SERVER_SECRET` (zero przestojów w korelacji)

Zmiana `SERVER_SECRET` modyfikuje deterministyczny labirynt i generowane *honey-creds*. Aby zachować ciągłość korelacji kampanii przez okres przejściowy (domyślnie 30 dni = `retention_days`), Nectar obsługuje **dwa sekrety równocześnie** (`server_secret_file` + `previous_secret_file`):

1. Przenieś aktualny plik sekretu do `deploy/secrets/nectar_secret_prev` (uprawnienia `0400`, właściciel `65532:65532`).
2. Wygeneruj nowy `deploy/secrets/nectar_secret`:
   ```bash
   openssl rand -hex 32 > deploy/secrets/nectar_secret
   chmod 0400 deploy/secrets/nectar_secret
   sudo chown 65532:65532 deploy/secrets/nectar_secret
   ```
3. Podmontuj `nectar_secret_prev` jako dodatkowy secret w `docker-compose.yml` i ustaw w `config.container.yaml`:
   ```yaml
   secrets:
     server_secret_file: /run/secrets/nectar_secret
     previous_secret_file: /run/secrets/nectar_secret_prev
   ```
4. Przeładuj `nectar-core`: `docker compose -f deploy/docker-compose.yml restart nectar-core`.
5. Po 30 dniach wyczyść `previous_secret_file: ""`, usuń stary plik i ponownie zrestartuj kontener.

---

## 4. Backup i spójna kopia SQLite (`VACUUM INTO`)

Najważniejsze dane na wolumenie `nectar_data` (`/data`):
- `/data/nectar.db` (+ `-wal`, `-shm`) — telemetria, kampanie, sesje,
- `/data/identity/` — unikalny odcisk persony (`identity.json`, klucze hosta SSH Ed25519/RSA, certyfikat TLS).

Nie kopiuj działającej bazy SQLite w trybie WAL zwykłym `cp`. Użyj atomowego `VACUUM INTO`:

```bash
# Przykład bezpiecznego snapshotu z poziomu hosta (wymaga sqlite3 na hoście)
BACKUP_DIR="/var/backups/nectar/$(date -u +%Y%m%d)"
mkdir -p "$BACKUP_DIR"

DATA_PATH="$(docker volume inspect -f '{{ .Mountpoint }}' nectar_nectar_data)"
sqlite3 "$DATA_PATH/nectar.db" "VACUUM INTO '$BACKUP_DIR/nectar.db';"
cp -a "$DATA_PATH/identity" "$BACKUP_DIR/identity"
chmod -R 0600 "$BACKUP_DIR"
```

---

## 5. Aktualizacja z zachowaniem `/data/identity`

Aby nie zmienić odcisku hosta (klucze SSH, certyfikat TLS, `hostname`, `boot_time` — ochrona przed wykryciem jako honeypot):

```bash
git pull
docker compose -f deploy/docker-compose.yml --profile tpot-lite build nectar-core
docker compose -f deploy/docker-compose.yml --profile tpot-lite up -d
```

- Wolumen `nectar_data` (w tym `/data/identity`) pozostaje nienaruszony.
- **Uwaga:** zmiana wartości `persona` w konfiguracji przy istniejącym `/data/identity` celowo zakończy się błędem — regeneracja wymaga świadomego użycia flagi `--regen-identity` (albo ręcznego archiwum i usunięcia `/data/identity`).

---

## 6. Monitoring własny i zalecane alerty

Obraz `distroless` nie zawiera `curl`/`wget`, dlatego monitoring `/healthz` wykonuj z zewnątrz (np. systemd timer, host cron lub Prometheus Blackbox Exporter):

```bash
curl -fsS http://127.0.0.1:9090/healthz
```

Przykładowe reguły alertów (VictoriaMetrics / `vmalert`):

- **Brak odpowiedzi rdzenia:** `up{job="nectar-core"} == 0` przez `2m` → *critical*,
- **Zrzuty ring-buffera:** `rate(nectar_ringbuffer_dropped_total[5m]) > 0` przez `5m` → *warning* (zwiększ `telemetry.ring_size` lub sprawdź I/O dysku),
- **Rozmiar bazy SQLite bliski limitu (500 MB):** `nectar_db_size_bytes > 419430400` (400 MiB) → *warning*, `> 480 MiB` → *critical*,
- **Zajętość dysku hosta:** `> 80%` → *warning*,
- **Spadek ukończenia strumieni slow-drip:** `histogram_quantile(0.5, sum by (le, protocol) (rate(nectar_stream_completion_ratio_bucket[15m]))) < 0.80` → *warning* (zbyt wolny tarpit powoduje timeouty klientów i zeruje koszt tokenów),
- **Podejrzenie false-positive (SEO/ludzie):** `increase(nectar_false_positive_suspect_total[1h]) > 0` → *warning*,
- **Zredeemowany honey-cred:** `increase(nectar_honey_cred_redeemed_total[5m]) > 0` → *info/high* (potwierdzony kill-chain międzyprotokołowy).
