# Automatic Playbooks: Design

Date: 2026-12-31. Status: approved 2026-12-31 with option A.

## Intent
When ARES opens an incident by itself, it also starts one playbook that an admin chose. The analyst then opens an incident that already has its lookups and AI summary, and at most one block request waiting for a decision.

## Goals and non-goals
- Goal: the routine first minutes of an investigation happen without a person.
- Goal: a person still decides on every block.
- Not included: approving anything automatically, real (non dry-run) blocks, several playbooks or rules, starting on manual incidents, notifications.

## Main decision: who is the requester?
Today the person who starts a run is the requester of its block and cannot approve it. An automatic run has no such person.

| Option | Consequence |
|---|---|
| **A. ARES is the requester; any active admin may approve (recommended)** | A machine asks and a person decides. The admin who chose the playbook may also approve its blocks, so a block can involve one person instead of two. |
| B. The admin who switched it on is the requester | Always two people. With a single admin, as in this lab, nobody could ever approve. |
| C. A system user account | Same effect as A, plus an account that could be given rights or be misused. |

With A:
- Requests a person makes, by hand or by starting a playbook, keep the two-person rule unchanged.
- The approval screen and the audit log say "requested by ARES, playbook chosen by {admin}". If that same admin approves, the audit entry records it.
- A second admin account makes real separation possible without a code change.

## Settings (admin, on the Automatic incidents card)
| Setting | Default | Range |
|---|---|---|
| Playbook to start | **none** | any enabled playbook |
| Most automatic runs per day | 30 | 1 to 200 |

- It needs automatic incidents to be on.
- Before saving, the card lists the steps and **where incident data will be sent without anyone clicking** (intel providers, AI model, Shuffle).
- The playbook editor warns when the playbook being edited runs automatically.

## What happens
1. ARES opens an incident. In the same transaction it plans the run for **one minute later**, so the alerts that follow are included.
2. At that time ARES checks again and skips the run when: the feature or the playbook is off, the incident is resolved, closed or marked false positive or benign, someone already started this playbook on it, or the daily limit is reached. The reason goes on the timeline.
3. Otherwise the existing runner carries out the steps as usual.
4. Alerts that join later never start it again: at most one automatic run per incident.

## The block step
- **Target "chosen by a person":** the source IP of the alert that opened the incident is used. ARES never picks another one.
- **Target "proposed by the AI":** works as today.
- Policy, allowlist, protected addresses, the false-positive guard, dry run and verification stay exactly as they are.
- No source IP, an IP outside the allowlist, or an IP that already has a block or a waiting request ends the run as `stopped` with that reason, not as `failed`: this will be common and is not a fault.

## Failure and control
- **Restart:** a planned run still starts. A step that was cut off is marked `interrupted` and never repeated by itself.
- **Retry:** nobody retries an automatic run. A person starts the playbook by hand and becomes the requester.
- **Cancel:** admins and analysts, as today.
- **Switching off:** planned runs are skipped when they fall due, with the reason on the timeline. Runs already in progress continue and can be cancelled.
- **Log text is untrusted:** an attacker can write into logs that the AI reads. The AI can still only propose an allowlisted IP from the incident, and a person decides.

## Changes
- Migration: two settings, a table of planned runs, and `started_by`, `started_ip` and `requested_by` may be empty (empty means ARES).
- Backend: the runner and the functions behind enrich, AI summary, Shuffle, proposals and block requests accept ARES as actor. The check that a person's rights still hold stays for people. ARES is accepted only inside an automatic run, never from an HTTP request.
- UI: the card, "ARES" as starter and requester, the editor warning, a warning when the daily limit is reached.

## Tests
One run per incident; joined alerts start nothing; each skip reason; one-minute wait; restart before and during a run; both kinds of target; no IP, not allowlisted, already blocked; approval by the admin who chose the playbook works and is recorded; person-made requests still refuse their own requester; an analyst cannot approve; no HTTP path can act as ARES; daily limit; roles; switching off.
A review of the response policy follows before merging, because this touches the approval rule.

## Build order
1. Migration, planner, runner changes and tests. 2. UI. 3. Policy review. 4. A real alert in the lab.
