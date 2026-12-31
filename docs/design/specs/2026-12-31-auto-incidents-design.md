# Automatic Incidents from Wazuh Alerts: Design

Date: 2026-12-31. Status: approved 2026-12-31.

## Intent
A serious Wazuh alert becomes an incident without anyone opening Live Monitoring, and repeated alerts of one attack end up in one incident. This is the base for starting playbooks automatically, which is a later design.

Today every alert is stored as an event, and a person creates the incident and links events by hand.

## Goals and non-goals
- Goal: no serious alert waits for someone to notice it.
- Goal: a brute force with hundreds of alerts makes one incident.
- Not included: starting playbooks, notifications, calling AI or threat intel, other sources than Wazuh. This feature sends nothing outside ARES and never requests a response.

## Approaches considered
| Approach | Trade-off |
|---|---|
| **Background worker over stored alerts (chosen)** | The alert is stored first and sorted within seconds. A crash or error loses nothing: unsorted alerts are picked up again. Needs one more table, because events are append-only. |
| Inside the webhook request | Slightly faster, but an error either loses the alert or makes Wazuh wait. |
| Let Wazuh decide which alerts to send as incidents | Rules live in a Wazuh file instead of the UI, and grouping is not possible there. |

## Settings (admin, on the Integrations page)
| Setting | Default | Range |
|---|---|---|
| Automatic incidents | **off** | on/off |
| Minimum severity | high (Wazuh level 10+) | low to critical |
| Group alerts within | 60 minutes | 5 minutes to 24 hours |
| Most new incidents per hour | 20 | 1 to 200 |

Before switching it on, the page shows what these settings would have done with the alerts of the last 24 hours: "12 alerts would have made 2 incidents". Only alerts that arrive after switching on are used; old ones never turn into incidents.

## What happens to an alert
1. Below the minimum severity: it stays in Live Monitoring as today.
2. Otherwise ARES looks for an incident to join. It must not be resolved or closed, and its newest matching alert must have arrived within the grouping time. Matching means:
   - the same host **and** the same source IP, whatever the rule, so the steps of one attack stay together; or
   - when the alert has no source IP, or only a loopback one: the same host and the same Wazuh rule.
3. Found: the alert is linked. If it is more severe than the incident, the severity is raised, never lowered. Incidents made by hand can be joined too.
4. Not found: a new incident is created, titled with the rule description and the host, with the alert's severity.

## Special cases
- **Marked false positive or benign, but still open:** further alerts join it quietly, so a known false alarm does not come back. An alert **more severe** than that incident makes a new one instead.
- **Resolved or closed:** a new alert makes a new incident that names the earlier one.
- **Limit per hour reached:** no new incident; the alert stays in Live Monitoring marked "not sorted: hourly limit", with a warning on the incident list and one audit entry. Joining existing incidents still works.
- **Very noisy attack:** at most 200 alerts are linked to one incident. Later ones only raise a counter shown on the incident, so the page and AI prompts stay usable.
- **Same alert sent twice:** already ignored when it is stored.
- **Two alerts at once:** one worker sorts them in order, so they cannot make two incidents.

## Records
- Automatic entries show **ARES** as the actor and carry the rule that matched and why ("same host and source IP"). No login account is created for it.
- Timeline: one entry when the incident is created, and one entry per batch of linked alerts instead of one per alert.
- Audit: settings changes, each automatic incident, severity raises and the limit.
- Lists show an "automatic" badge. MTTD is measured separately for automatic and manual incidents, because the automatic one is a few seconds by design.

## Changes
- Migration: a settings table, a table with what became of each alert (also the source of the "not linked" count), `created_by` and `linked_by` may be empty (empty means ARES).
- API: `GET`/`PUT /api/settings/auto-incidents` (admins write, everyone reads) and `GET /api/settings/auto-incidents/preview`.
- UI: a card next to Wazuh on the Integrations page, the badge, the limit warning.

## Tests
Threshold; grouping by host and IP; no IP and loopback; window passed; dismissed incident with equal and higher severity; resolved incident; severity raised only; hourly limit; 200-alert limit; error or restart mid-way without loss or duplicates; many alerts at once make one incident; old alerts untouched when switched on; roles; preview equals the real result.

## Build order
1. Migration, worker, settings API and tests. 2. UI. 3. A real alert in the lab with the setting on.
