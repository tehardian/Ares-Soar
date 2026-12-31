# AI Response Proposals: Design

Date: 2026-12-30. Status: approved by the owner.

## Intent
An analyst asks the AI for a mitigation on an open incident. The AI may propose one dry-run `block-ip` action with its reason and evidence. The proposal enters the normal approval queue. The AI decides nothing: the server's policy, a human approver and the verification step stay exactly as they are.

## Approaches considered
- **A. The AI answer becomes a pending request (chosen).** The analyst clicks once and a second person, an admin, approves or rejects. Smallest flow, and every proposal is on record.
- **B. The AI answer is a draft that the analyst submits.** One more human look, but one more click and a second place where proposals live. Easy to add later.
- **C. The AI runs by itself on new incidents, or executes its own proposals.** Rejected. Log text is written by attackers and could steer the model, it would send data out without anyone asking, and project rules require approval.

## Flow
1. An analyst or admin clicks **Ask AI for a proposal** in the incident's response panel. The panel names the active model and its destination before the click.
2. The server lists the candidates: IPs from the first 200 linked events (what the model is shown) that pass the existing request-time policy checks and have no pending or active block. **With no candidate it stops here**, says why, and sends nothing to the model.
3. The server sends the incident, timeline, linked events (numbered) and the candidate list to the active profile.
4. The model answers in JSON: propose one candidate, or propose nothing. Both need a reason.
5. The server validates the answer, runs the policy checks again, and creates the action as `pending_approval`.
6. Approval, execution, verification and rollback use the existing code, unchanged.

## Rules enforced by the server
- **Closed choice.** The target must be one of the candidates sent. Playbook and mode are set by the server, never read from the answer.
- **Evidence.** Every cited event number must have been sent, and a proposal must cite at least one event that contains the target IP.
- **Strict answer.** `decision` (`propose` or `none`), `target`, `reason` (1 to 1000 characters), `confidence` (`low`, `medium`, `high`) and `events`. One surrounding code fence is tolerated. Anything else unexpected, or a cut-off answer, creates nothing and returns 502.
- **Four eyes.** The person who clicked is the requester, so they cannot approve it. The AI has no account, role or token, and no code path leads from a model answer to approval.
- **Untrusted input.** Incident data is marked as data, not instructions. The rules above hold even if the model is fooled: the worst case is a wrong proposal for an allowlisted IP, waiting for a human, in dry run.
- **Existing limits stay.** One active action per target, open incidents only, no failover to another provider.

## Prompt
Fixed in code and separate from the summary prompt. The profile's extra instructions are **not** used, because they shape prose and could break the JSON. The reason is written in the language of the user's interface (English or Indonesian).

## Data and API
- Migration `0010`: `response_actions.ai_proposal jsonb NULL`. It holds reason, confidence, cited event IDs, profile, provider, model and destination. NULL means a person wrote the request.
- `POST /api/incidents/{id}/responses/propose`, body `{ "lang": "en" | "id" }`, admin and analyst only:

| Result | Status |
|---|---|
| Proposal created | 201 with the action |
| Model proposes nothing | 200 with the reason |
| No eligible IP, or incident closed | 409; the model is not called |
| Analyst not configured | 503 |
| Provider failed or answer invalid | 502 |
| Policy no longer allows it after the model answered | 403, as for a manual request |

- The existing request code is split so that manual and AI requests share one function for checks, insert, timeline and audit.
- The route sits outside the app-wide 15 s timeout, like the summary route.

## Records
- **Timeline:** the proposal, or "no action proposed" with the reason, as a `response` entry.
- **Audit:** `ai_response_requested` just before anything is sent, so a dropped request still leaves a record. Then `ai_response_proposed` for every call that reached the model, including failures and denials, with model and destination. A created proposal also gets the usual `response_requested` row.

## Interface
- The action card, on the incident and in the Response Center, shows an **AI proposal · not evidence** badge, the reason, the confidence as the model's own estimate, and the cited events.
- The approver sees all of this directly above the row with the approve and reject buttons. The reason is shown as plain text.
- When there is no candidate, the panel says which condition is missing, for example that no IP is on the allowlist.

## Tests
With a mock model, never a real provider:
- Valid proposal, and "none".
- Target outside the candidates, an event that was not sent, a cited event without the target, extra or missing fields, cut-off text.
- An injected instruction in an event title that makes the mock answer with a protected IP: nothing is created.
- No candidate: the mock receives no call.
- The incident is closed, or the IP leaves the allowlist, while the model is answering: nothing is created.
- The requester cannot approve; a read-only user gets 403.
- Audit rows exist for success and failure, without keys.

The `response-policy-reviewer` agent reviews the change before merge.

## Not in scope
Real firewall blocking, other playbooks, automatic runs, AI approval, and statistics on AI proposals.
