# AI Playbook Drafts: Design

Date: 2026-12-31. Status: approved by the owner on 2026-12-31.

## Intent
An admin describes a playbook in plain words. The active AI model picks the steps, and ARES fills in the editor. The admin checks it and saves it.

## Approaches considered
- **Fill in the editor (chosen).** A person sees every step before it can run.
- **Build and start it from an incident.** Faster, but nobody checks the steps before data leaves ARES.

## Rules
- Admins only. The endpoint saves, starts and approves nothing.
- Only the existing step types. The server checks the answer with the same rules as a playbook made by hand.
- What ARES cannot do is said in a note; with nothing left to do, the draft has no steps.
- Only the admin's text and the list of step types are sent, never incident data. The page names the destination first.
- Audit: `ai_playbook_requested` before anything is sent, `ai_playbook_drafted` with every result.

## API
`POST /api/playbooks/draft` `{request, lang}` returns `{name, description, steps, note}`.

## Also
- The page tells non-admins that only admins create and change playbooks.
- The example checks incident severity first, so it also works with lab addresses.
