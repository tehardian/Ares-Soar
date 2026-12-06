# ARES SOAR: Phase 2 Core SOC Design

Date: 2026-12-07. Status: the owner said to proceed with the author's choices ("langsung jalan aja pakai pilihanmu"). Builds on the Phase 1 design.

## Intent
Give analysts the core SOC loop before any real integration exists:
1. Security events arrive in one normalized shape.
2. Analysts group them into incidents.
3. Each incident is worked through a tracked lifecycle (status, severity, confidence, owner).
4. An append-only timeline keeps every step.

Phase 3 (Wazuh) will feed the same event endpoint and model.

## Goals
- A normalized event model with deduplication on `(source, source_event_id)`.
- An incident lifecycle with explicit allowed status transitions, plus severity, confidence and assignment.
- A per-incident timeline that is append-only, like `audit_log`.
- Incident list filters: status, severity, assignee, and text search.
- Every change is written to the audit log in the same transaction.
- UI pages:
  - Incidents list.
  - Incident detail: timeline, linked events, actions.
  - Live Monitoring: the event stream.
  - A real "Open incidents" tile on Overview.

## Non-goals
- Wazuh ingestion (Phase 3).
- Correlation, risk scoring, enrichment (Phase 4).
- WebSockets: the UI polls.
- Attachments. Deleting incidents or events.

## Anti-goals
- Editing or deleting events or timeline entries.
- A state change with no timeline row and audit row.
- `read_only` changing anything.

## Decisions (author's calls)
- **Event ingest:** `POST /api/events`, for admin and analyst sessions only.
  - Phase 3 adds a service credential for Wazuh, so there is no API key now.
  - A duplicate `(source, source_event_id)` returns 200 with the existing event; a new one returns 201.
- **Event fields:**
  - `source` (1 to 64 characters, `[a-z0-9_.-]`) and `source_event_id` (1 to 256 characters).
  - `occurred_at`. `severity`: `info`, `low`, `medium`, `high` or `critical`.
  - `category` (1 to 64 characters) and `title` (1 to 300 characters).
  - Optional `host`, `src_ip`, `dst_ip` and `username`.
  - `raw` (JSON, bounded by the 64 KB body limit).
  - `received_at` is set by the server.
- **Incident severity:** `low`, `medium`, `high` or `critical`. Confidence is 0 to 100 or null.
- **Status machine:**
  - `open → investigating → contained → resolved → closed`.
  - Any non-closed state can go straight to `resolved`.
  - `resolved` can go back to `investigating` (reopen).
  - `closed` is final.
  - `resolved_at` is set when entering `resolved` and cleared on reopen.
- **Assignment:** the assignee must be an active user who is not `read_only`. `null` unassigns.
- **Incident number:** each incident gets a sequential, human-friendly number shown as `INC-<number>`, separate from its UUID.
- **Timeline entry kinds:** `created`, `status_changed`, `severity_changed`, `confidence_changed`, `assigned`, `title_changed`, `comment`, `event_linked`.
- **Database:**
  - `events` and `incident_timeline` are append-only through the same trigger function as `audit_log`.
  - `ares_app` gets SELECT and INSERT only on those two tables.
- **Linking events:** done on create (`event_ids`) and through `POST /api/incidents/{id}/events`. Re-linking the same event does nothing, and an event can belong to several incidents.
- **Pagination:** keyset pagination on `(created_at, id)` for incidents and `(received_at, id)` for events, with a limit of 1 to 200 and 50 by default.
- **Search:** case-insensitive `ILIKE` on the title. The search term's `%` and `_` are escaped.
- **Integration health:** the existing `/api/integrations` (configured or not_configured) stays as is. Last-sync times arrive with the first integration in Phase 3.

## API (all JSON; reads need any role, writes need admin or analyst)
- `POST /api/events` and `GET /api/events?source=&severity=&limit=&before=`
- `POST /api/incidents` with `{title, description?, severity, confidence?, event_ids?}` returns 201.
- `GET /api/incidents?status=&severity=&assignee=<uuid|me|none>&q=&limit=&before=`
- `GET /api/incidents/{id}` returns `{incident, events[], timeline[]}`.
- `PATCH /api/incidents/{id}` with `{status?, severity?, confidence?, assignee_id?, title?}`. An illegal transition returns 409, and a closed incident returns 409 for any change.
- `POST /api/incidents/{id}/comments` with `{body}` (1 to 5000 characters) returns 201.
- `POST /api/incidents/{id}/events` with `{event_ids}` returns 200.
- `GET /api/incidents/stats` returns `{open_by_severity}`, the counts behind the Overview tile.
