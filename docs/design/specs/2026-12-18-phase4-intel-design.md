# ARES SOAR: Phase 4 Intelligence Design

Date: 2026-12-18. Status: the owner said to continue with the author's choices ("lanjutkan phasenya", following "menurut usulan anda").

## Intent
An analyst looking at an incident should see four things without leaving ARES:
1. What the outside world knows about its IP addresses.
2. Which ATT&CK techniques its alerts point to.
3. How risky it is, and why.
4. Which other events probably belong to it.

Every number must be explainable, and every suggestion must say what it rests on.

## Goals
- IP enrichment from VirusTotal, AlienVault OTX and AbuseIPDB, through each provider's own API key.
  - A provider without a key reports `not_configured`. A provider that answers 429 records `rate_limited`, and any other failure records `error`. One provider failing never fails the lookup.
- An enrichment history that is append-only, plus a 24-hour cache per (IP, provider) for successful results, to respect free-tier limits.
- ATT&CK technique and tactic mapping, read from Wazuh's `rule.mitre` in linked events. ARES ships no ATT&CK dataset.
- An explainable risk score per incident, with each factor shown with its points and reason.
- Correlation suggestions: unlinked events within ±24 h of the incident's events that share a source IP, host or username. Each suggestion lists its reasons, and the analyst decides whether to link it.

## Non-goals
- Domains, URLs and file hashes. Events carry no such fields yet.
- Neo4j and the Attack Graph page. The project says to add Neo4j only when relationship queries need it.
- Automatic enrichment on ingest: lookups are analyst-triggered, so quotas are spent deliberately.
- Asset criticality. There is no asset inventory, so the score shows this factor as unavailable instead of guessing.

## Anti-goals
- Sending private, loopback, link-local, CGNAT, multicast or documentation IPs to third parties. These are skipped before any call.
- Correlation presented as proof, or a risk score with hidden inputs.
- API keys appearing in logs, errors, stored results or responses.

## Decisions (author's calls)
- **HTTP client:** `reqwest` (rustls, JSON), shared in `AppState`, with a 10 s timeout per call. Providers are queried concurrently.
- **Provider base URLs** default to the public APIs. `VIRUSTOTAL_BASE_URL`, `OTX_BASE_URL` and `ABUSEIPDB_BASE_URL` can override them, for tests or a proxy.

### Provider calls and verdicts
Verdicts are `malicious`, `suspicious`, `harmless` or `unknown`. Scores run from 0 to 100.

| Provider | Call | Verdict | Score |
|---|---|---|---|
| AbuseIPDB | `GET /api/v2/check?ipAddress=&maxAgeInDays=90` with header `Key` | `malicious` at 75 or above, `suspicious` at 25 or above, else `harmless` | `abuseConfidenceScore` |
| VirusTotal | `GET /api/v3/ip_addresses/{ip}` with header `x-apikey` | `malicious` when 3 or more engines flag it; `suspicious` when at least 1 flags it malicious or suspicious; `harmless` otherwise; `unknown` when no engines ran | the flagged share of engines, from 0 to 100 |
| OTX | `GET /api/v1/indicators/IPv4/{ip}/general` with header `X-OTX-API-KEY` | `suspicious` when it appears in 1 or more pulses, else `harmless`. Pulses are reports, not verdicts, so OTX never says `malicious` | `min(100, pulses × 10)` |

- **Stored summary:** a few fields per provider (country, ISP or AS owner, report counts), never the full response.

### Risk score
The factors below are added up and the total is clamped to 0–100. The weights are constants in code.

| Factor | Points |
|---|---|
| Severity | low 10, medium 30, high 50, critical 70 |
| Analyst confidence, if set | `(confidence − 50) / 5`, so from −10 to +10 |
| Threat intel | +20 if any incident IP has a `malicious` verdict; else +10 if any has `suspicious` |
| ATT&CK | +5 per mapped technique, at most +10 |
| Linked events | +2 per extra event, at most +10 |
| Asset criticality | 0 points, marked unavailable |

The score maps to a level: 80 or more is critical, 60 or more is high, 35 or more is medium, and anything lower is low.

### API
Reads are open to any role; writes need admin or analyst.
- `POST /api/intel/lookup` with `{ip}` → `{ip, results[]}`. Each result has `provider`, `status`, `verdict`, `score`, `summary`, `looked_up_at` and `cached`. The lookup is audited.
- `GET /api/intel/enrichments?limit=&before=` returns the recent history.
- `POST /api/incidents/{id}/enrich` enriches every public IP of the linked events. It adds an `enriched` timeline entry and an audit row. A closed incident returns 409.
- `GET /api/incidents/{id}/analysis` → `{risk: {score, level, factors[]}, attack: {techniques[], tactics[]}, indicators[], related[]}`.

### UI
- Incident detail gets four cards: Risk (score and factor table), ATT&CK (technique links to attack.mitre.org), Threat intel (an Enrich button and a result per IP and provider), and Related events (each with its reasons and a Link button).
- The Threat Intelligence page gets a manual IP lookup and the recent history.
