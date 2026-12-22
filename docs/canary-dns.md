# Moduł DNS Canary & Exfiltration Trap (`docs/canary-dns.md`)

> **Status:** **Planowany moduł Etapu 3c** — nie jest jeszcze zaimplementowany w bieżącym MVP.  
> Ten dokument opisuje docelową architekturę, wymagania sieciowe oraz procedurę delegacji NS (zgodnie z [`DESIGN.md`](../DESIGN.md) §4.6 i §6.4).

---

## 1. Cel modułu

Własny, samowystarczalny odbiornik DNS (`53/udp`, opcjonalnie `53/tcp`) dla **Embedded Canarytokens** wstrzykiwanych w:
- fałszywe klucze i sekrety (np. AWS, `kubeconfig`, `.env`),
- zrzuty SQL i dokumenty w labiryncie HTTP / narzędziach MCP,
- odpowiedzi emulowanego cloud IMDS (`169.254.169.254`).

Gdy agent AI lub napastnik użyje wykradzionego sekretu poza honeypotem (albo spróbuje eksfiltracji danych przez *DNS tunneling*), zapytanie trafia na naszą subdomenę — bez zależności od zewnętrznych serwisów typu Canarytokens.

---

## 2. Wymagania sieciowe i systemowe

- **Publiczny port `53/udp`** (oraz opcjonalnie `53/tcp` dla większych odpowiedzi / RFC zgodności) skierowany na IP VPS z Nectar.
- Jeśli host używa `systemd-resolved` na `127.0.0.53:53`, wyłącz nasłuch na publicznym interfejsie lub zwiąż listener bezpośrednio z publicznym adresem IP.
- Zalecane mapowanie nieuprzywilejowane w kontenerze (np. `53:5353/udp`), aby nie nadawać `CAP_NET_BIND_SERVICE`.
- Izolacja: `nectar-core` nie działa jako otwarty rekursywny resolver! Odpowiada wyłącznie autorytatywnie dla skonfigurowanej domeny kanarków (`NXDOMAIN` lub syntetyczny rekord `A`/`TXT` dla reszty — zero ryzyka amplifikacji DDoS).

---

## 3. Delegacja DNS (strefa NS)

Aby przekazać subdomenę np. `canary.twojadomena.pl` pod kontrolę Nectar, u rejestratora / w DNS domeny nadrzędnej (`twojadomena.pl`) dodaj dwa rekordy:

```dns
ns-canary.twojadomena.pl.   3600  IN  A    203.0.113.10
canary.twojadomena.pl.      3600  IN  NS   ns-canary.twojadomena.pl.
```

*(Zastąp `203.0.113.10` publicznym adresem IPv4 swojego serwera Nectar.)*

Weryfikacja po propagacji:

```bash
dig @203.0.113.10 test-token.canary.twojadomena.pl A
dig +trace test-token.canary.twojadomena.pl A
```

---

## 4. Planowane zabezpieczenia i telemetria

- Twarde limity pakietów na IP i podsieć `/24` (ochrona przed zalaniem UDP).
- Brak odpowiedzi rekursywnych (zawsze `RA=0`), minimalne rozmiary odpowiedzi (ochrona przed DNS amplification).
- Dekodowanie subdomen (base32/hex) pod kątem prób *DNS tunneling* (MITRE `T1048.003`).
- Korelacja z kampanią po identyfikatorze tokena zakodowanym w etykiecie subdomeny (`<cred_id>.canary.twojadomena.pl`) oraz inkrementacja `nectar_canary_hits_total{source="dns"}`.
- Alertowanie w czasie rzeczywistym (przez planowany sidecar `nectar-egress`).
