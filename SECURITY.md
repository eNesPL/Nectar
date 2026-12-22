# Polityka bezpieczeństwa — Nectar

## Zasady etyczne i zakres użycia

**Nectar** jest systemem **wyłącznie defensywnym**:
- służy do dezinformacji, tarpitu, wyczerpywania zasobów nieautoryzowanych skanerów/agentów AI oraz zbierania telemetrii bezpieczeństwa,
- **nie wykonuje żadnych działań ofensywnych (*hack-back*)**, nie skanuje ani nie atakuje urządzeń użytkowników,
- przed wdrożeniem publicznym sprawdź regulamin swojego dostawcy VPS/hostingu pod kątem prowadzenia honeypotów i obsługi zgłoszeń *abuse*.

---

## Kluczowe gwarancje bezpieczeństwa (Defense-in-Depth)

1. **Zero `os/exec`:** żaden moduł (w tym emulowany shell SSH/VFS) nie uruchamia procesów systemowych. Wszystkie komendy i pliki działają wyłącznie w pamięci.
2. **Minimalny obraz wykonawczy:** kontener produkcyjny używa `gcr.io/distroless/static-debian12:nonroot` (UID/GID `65532:65532`) — bez `/bin/sh`, `bash`, `curl`, `python` czy menedżera pakietów.
3. **Hardening runtime (Docker Compose):**
   - `read_only: true` (zapis wyłącznie do zamontowanych wolumenów `/data` i `/data/quarantine`),
   - `cap_drop: [ALL]` (mapowanie portów na hoście eliminuje potrzebę `CAP_NET_BIND_SERVICE`),
   - `security_opt: ["no-new-privileges:true"]`,
   - `pids_limit: 256`, `mem_limit: 384m`, `GOMEMLIMIT=326MiB`.
4. **Brak egressu dla `nectar-core`:** rdzeń działa w sieci wewnętrznej (`internal: true`) i nigdy nie inicjuje połączeń wychodzących — nie może posłużyć jako proxy ani punkt *pivot*. Przyszłe integracje wymagające egressu (webhooki, CrowdSec/AbuseIPDB/MISP, ACME) będą izolowane w osobnym sidecarze `nectar-egress` z allowlistą hostów.
5. **Kwarantanna uploadów:** przesyłane pliki (`POST`/`PUT`) są limitowane rozmiarem (maks. 10 MiB na upload, `retention.max_quarantine_mb` domyślnie 256 MB), zapisywane z uprawnieniami `0400`, nigdy nie są rozpakowywane ani uruchamiane. Na hoście produkcyjnym zalecany jest dedykowany mont `noexec,nosuid,nodev`.
6. **Ochrona przed Self-DoS:** limity `max_conn_per_ip`, `max_conn_per_subnet24`, `global_max_conn`, `max_long_streams`, twarde timeouty klas połączeń oraz wyrażenia regularne RE2 (w Go) bez katastroficznego backtrackingu.
7. **Sekrety i panele administracyjne:**
   - `SERVER_SECRET` i token UI są ładowane wyłącznie przez Docker secrets / pliki `0400`, nigdy z obrazu ani repozytorium.
   - Nano Web UI (`/api/*`), `/metrics` i Grafana są publikowane wyłącznie na `127.0.0.1` po stronie hosta (dostęp przez tunel SSH lub reverse proxy z TLS i autoryzacją).
   - Grafana ma wyłączoną rejestrację (`GF_USERS_ALLOW_SIGN_UP=false`) i dostęp anonimowy (`GF_AUTH_ANONYMOUS_ENABLED=false`).

---

## Zgłaszanie podatności

Jeśli odkryjesz podatność w Nectar (szczególnie: obejście limitów pamięci/CPU, błąd parsera protokołu prowadzący do paniki lub wycieku danych, obejście autoryzacji UI, możliwość wykonania kodu lub ruchu wychodzącego):

1. **Nie publikuj szczegółów (PoC) publicznie** przed przygotowaniem poprawki.
2. Zgłoś problem prywatnym kanałem utrzymującego repozytorium (np. GitHub Security Advisories — *Private vulnerability reporting*).
3. W zgłoszeniu podaj:
   - wersję / commit oraz aktywną `persona` i konfigurację (bez sekretów!),
   - opis wpływu i minimalne kroki reprodukcji,
   - ewentualną propozycję obejścia lub poprawki.

Postaramy się potwierdzić odbiór zgłoszenia w ciągu 72 godzin i przekazać plan naprawczy.
