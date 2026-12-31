# ARES SOAR: Phase 3 Wazuh Ingestion Design

Date: 2026-12-07. Status: the owner chose the author's proposal ("menurut usulan anda").

## Intent
Wazuh is the eyes and ears; ARES is the SOAR layer. Wazuh alerts must arrive in ARES as normalized events, so analysts can raise incidents from real detections.

## Decisions
- **Push, not pull.** Wazuh's integrator daemon sends each alert to ARES through a custom integration (`custom-ares`), filtered by rule level in `ossec.conf`. The Wazuh API credentials (`WAZUH_BASE_URL`, `WAZUH_USERNAME`, `WAZUH_PASSWORD`) are dropped until a feature needs them.
- **Endpoint:** `POST /api/integrations/wazuh/alerts`.
  - Auth is `Authorization: Bearer <WAZUH_WEBHOOK_TOKEN>`, not a user session.
  - A token shorter than 32 characters is a startup config error.
  - If the token is unset, the integration is `not_configured`: the endpoint answers 503 and startup still succeeds.
  - A wrong or missing token gets 401 and a log warning. It is not written to the audit log, so a flood cannot grow it.
- **Normalization** (`source = "wazuh"`):

  | ARES field | Wazuh alert |
  |---|---|
  | `source_event_id` | `id` (required; missing → 400) |
  | `occurred_at` | `timestamp` (`+0000` offsets accepted; receive time if absent or unparsable) |
  | `severity` | `rule.level`: 0–3 info, 4–6 low, 7–9 medium, 10–12 high, 13+ critical |
  | `category` | first entry of `rule.groups`, else `wazuh` |
  | `title` | `rule.description`, cut to 300 characters |
  | `host` | `agent.name` |
  | `src_ip`, `dst_ip` | `data.srcip`, `data.dstip`; for Windows alerts `ipAddress` or `sourceIp`, and `destinationIp`, from `data.win.eventdata` (dropped if not a valid IP) |
  | `username` | `data.srcuser`, else `data.dstuser`, else `data.win.eventdata.targetUserName` |
  | `raw` | the whole alert |

- **Duplicates:** a repeated alert `id` returns 200 with the stored event (same as `/api/events`).
- **Integration health:** `/api/integrations` adds `last_event_at` per integration, which is the newest event `received_at` for that source.
- **Overview:** the "Alerts ingested (24h)" tile becomes real through `GET /api/events/stats` → `{ last_24h }`.
- **UI:** an Integrations page lists the status and last event time.
- **Integration script:** `integrations/wazuh/custom-ares` runs on Wazuh's bundled Python and uses only the standard library. A runbook covers install and the `ossec.conf` block.

## Non-goals
- Response actions (VirusTotal, notifications, IP blocking, Active Response). These come in Phases 4–5, behind approval.
- Pulling from the Wazuh API or indexer, and agent inventory.
- Running a Wazuh manager in this repo's compose: the host has 7.4 GB of RAM, and a Wazuh install already exists in the Kali distro.
