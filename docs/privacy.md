# Prywatność, RODO i minimalizacja danych

Niniejszy dokument opisuje zasady przetwarzania i ochrony danych w projekcie **Nectar** (zgodnie z [`DESIGN.md`](../DESIGN.md) §10).

---

## 1. Podstawa prawna i cel

Adres IP stanowi w świetle RODO (GDPR) daną osobową. Nectar przetwarza wyłącznie minimalne dane techniczne ruchu kierowanego na celowo wystawione usługi-pułapki w oparciu o **uzasadniony interes administratora** (art. 6 ust. 1 lit. f RODO): ochronę infrastruktury, analizę zagrożeń oraz badanie automatycznych skanerów i agentów AI.

System **nie służy do profilowania zwykłych użytkowników** ani indeksowania ruchu SEO.

---

## 2. Hashowanie adresów IP i rotacja soli

- W tabeli zdarzeń (`events`) przechowywany jest **pseudonimizowany skrót adresu IP**:
  `src_ip_hash = HMAC(rotating_salt, ip)`
- Sól kryptograficzna (`rotating_salt`) jest **rotowana co 30 dni** (równolegle z okresem retencji), co uniemożliwia długoterminową korelację tożsamości po wygaśnięciu okna analitycznego.
- Metryki Prometheus (`/metrics`) **nigdy** nie zawierają surowych adresów IP ani pełnych URL-i (wyłącznie etykiety o niskiej kardynalności).
- Pełne adresy IP (jeśli zostaną włączone integracje eksportu IOC) mogą być przechowywane wyłącznie w krótkotrwałej kolejce eksportu / logu krótkoterminowym (`privacy.ip_log_retention_days: 7`).

---

## 3. Retencja i automatyczna ochrona dysku

Domyślne ustawienia w [`deploy/config.container.yaml`](../deploy/config.container.yaml):

| Parametr | Domyślna wartość | Znaczenie |
| :--- | :--- | :--- |
| `retention.retention_days` | `30` | Automatyczne usuwanie starszych zdarzeń i rekordów `honey_creds` |
| `retention.max_db_size_mb` | `500` | Górny limit rozmiaru bazy SQLite |
| `retention.max_quarantine_mb` | `256` | Górny limit rozmiaru katalogu `/data/quarantine` |
| `privacy.ip_log_retention_days` | `7` | Krótkoterminowa retencja surowych adresów IP (gdy dotyczy) |

W stosie `tpot-lite` VictoriaMetrics i VictoriaLogs również uruchamiane są z `-retentionPeriod=30d`.

---

## 4. Hasła atakujących (`mask_passwords`)

- Domyślnie `privacy.mask_passwords: false` — hasła podawane w sesjach SSH/Redis (wyłącznie wobec pułapek) są zapisywane w celach analitycznych (słowniki, detekcja użycia *honey-creds*).
- Aby ograniczyć przechowywanie potencjalnych prawdziwych haseł wpisanych przez pomyłkę lub ponownie użytych, ustaw `privacy.mask_passwords: true` — w widokach API/UI hasła są wtedy maskowane (`[masked:len=N]`).
- W planowanych eksportach zewnętrznych (STIX/MISP/webhook) hasła są zawsze maskowane.
- Przechwycone próbki z kwarantanny nigdy nie są dołączane do raportów — raportowany jest wyłącznie ich skrót SHA-256.

---

## 5. Ochrona przed false-positive (Zero-FP) dla ludzi i SEO

Nectar stosuje wielowarstwowe zabezpieczenia przed przypadkowym uwięzieniem zwykłych użytkowników lub wyszukiwarek:

- Każda strona labiryntu wysyła nagłówek `X-Robots-Tag: noindex, nofollow, noarchive`.
- Punkty wejścia (canaries) znajdują się wyłącznie na ścieżkach niedostępnych ze zwykłej nawigacji (`robots.txt`, `llms.txt`, `sitemap-internal.xml`, ukryte linki `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"`).
- Moduł HTTP obsługuje białą listę SEO (`seo_whitelist: true`) dla Googlebot/Bingbot (weryfikacja rDNS/ASN).
- Metryka `nectar_false_positive_suspect_total` pozwala monitorować i alertować ewentualne podejrzane trafienia.


## 6. Szczegóły historii żądań i redakcja

Panel historii ruchu zapisuje metadane żądań potrzebne do rekonstrukcji przebiegu kampanii: metodę HTTP, ścieżkę i parametry URL, User-Agent, Referer, Accept, Content-Type, JA4/JA4H, rozmiar żądania, typ zdarzenia i powiązany identyfikator kampanii. Dla GraphQL zapisywane są nazwa operacji i tekst zapytania; obiekt `variables` nie jest zapisywany.

Wartości parametrów o nazwach sugerujących dane uwierzytelniające (np. `token`, `api_key`, `password`, `secret`, `signature`) są zastępowane przez `[REDACTED]`. Analogiczna redakcja obejmuje query string w Referer oraz literały credentiali w tekście GraphQL. Nagłówki `Authorization`, `Cookie` i `Set-Cookie` nie są zapisywane. Dane historii są dostępne wyłącznie przez uwierzytelnione API Nano UI i podlegają retencji SQLite.

**Uwaga dotycząca aktualizacji:** szczegółowe metadane są zbierane od wersji, która je wprowadza. Starsze rekordy w SQLite nie zawierają informacji, których wcześniejsza wersja nie zapisywała, więc nie da się odtworzyć z nich historycznych parametrów URL, User-Agent ani Referer.
