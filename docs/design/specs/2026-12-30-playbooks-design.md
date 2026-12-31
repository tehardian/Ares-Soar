# Multi-step Playbooks: Design

Date: 2026-12-30. Status: approved by the owner on 2026-12-30.

## Intent
Admins build a playbook in the UI from steps that ARES already knows how to do. An analyst runs it on an incident. ARES carries out the steps in order, records each result, and stops for a person before anything that changes state. Today the only playbook is fixed in code and has one action.

## Approaches considered
**Who runs the steps**
- **A. A runner inside the backend, with PostgreSQL as its queue (chosen).** A run survives a closed tab and a backend restart. It needs no new service.
- **B. The browser calls one step after another.** Less code, but closing the tab stops the run halfway.
- **C. Shuffle runs everything.** A mature visual editor, but another heavy service, and approval and policy would sit outside ARES.

**How a playbook is edited**
- **An ordered list with a form per step (chosen).** Clear on every screen size and easy to validate.
- **A drag-and-drop canvas with branches.** Looks impressive, but costs much more and is not needed while playbooks are linear.

## Steps in the first version
| Step | What it does | Settings | Data leaves ARES |
|---|---|---|---|
| `enrich` | Looks up the incident's public IPs with the enabled intel providers | none | IPs, to those providers |
| `ai_summary` | Writes the AI summary to the timeline | none | incident data, to the active model |
| `condition` | Continues only if the condition holds, otherwise ends the run normally | severity at least X, or an intel verdict of at least suspicious or malicious | no |
| `shuffle` | Sends the incident to the Shuffle webhook | none | incident data, to Shuffle |
| `block_ip` | Requests a dry-run block and waits for approval | target: chosen by the person who starts the run, or proposed by the AI | only with the AI option |

Every step calls the function that the matching button uses today. No step can run a command, call a free-form URL or change its mode.

## A run
1. An admin or analyst opens an incident, picks an enabled playbook and sees its steps and every destination that will receive data. If the playbook needs a target, they choose one of the IPs the policy allows.
2. ARES stores the run with a **copy of the steps**, so a later edit does not change it.
3. The runner takes one step at a time and stores its result before taking the next.
4. At `block_ip` the run becomes `waiting_approval`. The request appears in the Response Center like any other. **The approval code does not change:** the runner only watches the outcome.
5. Verified: the run continues. Rejected: the run ends as `stopped`. Verification failed: the run ends as `failed`.

Run statuses: `queued`, `running`, `waiting_approval`, `completed`, `stopped`, `failed`, `cancelled`.

## Rules enforced by the server
- **Policy, allowlist, four eyes and dry run stay as they are.** The person who starts the run is the requester, so they cannot approve its block. The runner has no way to approve.
- **The run has the starter's rights, checked again before every step.** If the account is disabled or loses its role, the run fails.
- **Roles:** admins create, edit, enable and archive playbooks. Admins and analysts start and cancel runs. Only the person who started a run may retry it: its block request is filed in their name, so anyone else could retry it and then approve it alone (changed after the policy review). Read-only users only look.
- **Limits:** 1 to 10 steps, at most one `block_ip`, one unfinished run per playbook and incident, open incidents only.
- **Failure stops the run.** Nothing is skipped silently. The person who started the run may retry from the failed step, while the playbook is still enabled.
- **Restart:** a step that was in progress when the backend stopped is marked `interrupted` and is **not** repeated automatically, because its data may already have been sent. A person decides whether to retry.
- **Not configured:** a step whose integration is missing fails with that reason. The start screen warns about it beforehand.
- **Cancel** stops before the next step. A request already waiting for approval stays in the Response Center until someone decides on it.

## Data
Migration `0011`:
- `playbooks`: name, description, steps (JSON), enabled, archived, who changed it and when.
- `playbook_runs`: playbook, incident, copy of the steps, chosen target, status, starter, times.
- `playbook_run_steps`: run, position, status, short result, error, linked response action, times.
- Timeline kind `playbook`.

Playbooks with runs are archived, never deleted. The runner claims work with `FOR UPDATE SKIP LOCKED`, so no step is taken twice.

## API
- `GET/POST /api/playbooks`, `PUT /api/playbooks/{id}`, `POST /api/playbooks/{id}/archive`
- `POST /api/incidents/{id}/playbook-runs` with `{playbook_id, target?}`; `GET` lists the incident's runs
- `GET /api/playbook-runs`, `POST /api/playbook-runs/{id}/retry`, `POST /api/playbook-runs/{id}/cancel`

The manual block and the AI proposal on an incident keep working without a playbook.

## Interface
- **Playbooks:** list with name, steps, enabled and run counts. Admins get an editor: add a step, move it up or down, remove it, set its options. A new playbook starts empty or from the example "Investigate a brute force": `enrich`, `condition` (verdict at least suspicious), `ai_summary`, `block_ip`.
- **Incident:** a Playbook card to start a run and follow each step.
- **Workflow Executions:** all runs with their steps, retry and cancel, next to today's response actions.

A step list looks like this:
```
1  Look up IPs           done      203.0.113.9: malicious (OTX)
2  Continue if verdict   passed    at least suspicious
3  AI summary            done
4  Block IP (dry run)    waiting   Response Center: approval by a second person
```

## Records
- **Timeline:** run started and ended, plus the entries that each step already writes.
- **Audit:** playbook created, changed, enabled and archived; run started, retried, cancelled and ended; plus the existing rows of each step, under the starter's name with the run ID.

## Tests
With mock providers only:
- Validation of steps and limits; roles for every route.
- A full run that waits, is approved by a second admin, and completes; the same with a rejection.
- The starter cannot approve.
- A condition that ends the run; a failing step, then a retry that does not repeat finished steps.
- A restart in the middle of a step: marked interrupted, no second call to the provider.
- Two runners at once take each step only once.
- The starter is disabled, the incident is closed, or the IP leaves the allowlist while the run is in progress.
- An edit during a run changes nothing in that run.

The `response-policy-reviewer` agent reviews the change before merge.

## Build order
1. Migration, playbook storage and validation, the runner, and the steps, with tests.
2. The editor, the incident card and the executions page.

Each part is a separate commit on `feat/playbooks`.

## Not in scope
Automatic triggers on new alerts, branches and loops, parallel steps, timers, real firewall blocking, steps that run commands, and import or export. Automatic triggers are the natural next feature, because the runner makes them possible.
