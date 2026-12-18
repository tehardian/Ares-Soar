# ARES SOAR: Phase 5 Response Design

Date: 2026-12-18. Status: the owner chose the author's proposal ("menurut usulan anda"): ARES runs playbooks itself (Shuffle comes later), and the first action is a dry-run IP block.

## Intent
ARES can now act, so the order is fixed: the policy check comes first, then an explicit approval, then execution, then verification. Anything that skips a step does not exist.

The first action, "block IP", is simulated. ARES records exactly what it *would* run and keeps a simulated blocklist so verification and rollback can be exercised end to end. No firewall, host or network is touched.

## Goals
- A code-defined playbook catalog, starting with `block-ip` (action `block_ip`, mode `dry_run`).
- A server-side policy check when the action is requested, and again when it is approved. Every check is stored with its result.
- **Four-eyes approval:** an admin who is not the requester approves or rejects.
- **Target allowlist:** CIDR entries managed by admins. A target outside it is denied.
- **Idempotency:** at most one active action (pending, or executed and in effect) per action and target, enforced by a unique index. Approval locks the row, so a double approval cannot execute twice.
- **Verification:** after execution the result is checked against the simulated blocklist. The action is `verified` only if the check passes; otherwise it is `verification_failed`.
- **Rollback (admin only):** removes the simulated block and verifies that it is gone, which gives status `rolled_back`.
- **Record keeping:** who requested, approved or rejected, and rolled back, with timestamps. Every step writes an incident timeline entry (`response`) and an audit row in the same transaction. Policy denials are audited with outcome `denied`.

## Non-goals
- Live execution: there is no live mode, and a request for one gets 400.
- Shuffle, and playbooks stored in the database.
- Actions other than `block_ip`.

## Policy checks
At request time:

| Check | Passes when |
|---|---|
| `incident_open` | the incident is not closed |
| `target_on_incident` | the target IP is the source or destination of a linked event (evidence-driven) |
| `target_allowlisted` | the target falls inside an allowlist CIDR |
| `target_not_protected` | the target is not loopback, unspecified, multicast or broadcast, and is not one of ARES's own trusted proxies |
| `mode_dry_run` | always true, because only dry-run exists |

At approval time, the request checks run again, plus:

| Check | Passes when |
|---|---|
| `approver_is_admin` | the approver has the admin role |
| `approver_not_requester` | the approver is not the person who made the request |

A failed check at request time returns 403 `policy_denied` with the list of checks, and no action is created. A failed check at approval time also returns 403, and the action stays pending.

## Statuses
`pending_approval` leads to one of three outcomes:
- `rejected`.
- `verified`, which can later become `rolled_back`.
- `verification_failed`.

Only `pending_approval` and `verified` hold the per-target slot.

## API
- `GET /api/response/playbooks`
- `GET /api/response/allowlist`. Admins can also `POST` (with `{target, note}`) and `DELETE /api/response/allowlist/{id}`.
- `POST /api/incidents/{id}/responses` with `{playbook, target, mode?}` requests an action (admin or analyst). `GET /api/incidents/{id}/responses` lists them.
- `GET /api/response/actions?status=`
- `POST /api/response/actions/{id}/approve` and `/reject`, each with `{note?}`.
- `POST /api/response/actions/{id}/rollback` (admin only: lifting containment is an admin decision).

## UI
- **Response Center:** pending approvals with Approve and Reject, every action with its checks, result and verification, and the allowlist (editable by admins).
- **Incident detail:** a Response card that requests "Block IP (dry run)" for an IP of a linked event and lists the incident's actions.
