# ARES SOAR

**English** · [Bahasa Indonesia](README.id.md)

[![CI](https://github.com/tehardian/Ares-Soar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tehardian/Ares-Soar/actions/workflows/ci.yml) ![Rust](https://img.shields.io/badge/backend-Rust-b7410e) ![React](https://img.shields.io/badge/frontend-React%20%2B%20TypeScript-3178c6) ![PostgreSQL](https://img.shields.io/badge/database-PostgreSQL-336791) ![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![Status](https://img.shields.io/badge/status-lab%20project-orange)

**From a Wazuh alert to a decision, with a person in charge and every step on record.**

ARES (Adaptive Response & Evidence-driven Security) is a self-hosted SOAR platform for a home or test lab. SOAR stands for security orchestration, automation and response. ARES turns serious alerts into incidents, looks up the IP addresses involved, runs playbooks, and asks a person before anything is blocked.

- **It does the routine part.** Repeated alerts become one incident, and a playbook can start by itself.
- **A person decides.** The AI and the playbooks can request a block. Only an admin can approve it.
- **It keeps records.** Every action lands on the incident timeline and in an append-only audit log.
- **It runs on your machine.** You choose the AI model, including a local one, and every outside service is optional.

> **Blocks are simulated.** ARES checks, approves, records and verifies a block, but it does not change any firewall or host yet. This is a lab project, not a production security product.

**Contents:** [Quick start](#quick-start) · [Screenshots](#screenshots) · [User flow](#user-flow) · [Features](#features) · [Integrations](#integrations) · [Configuration](#configuration) · [How it works](#how-it-works) · [Operations](#operations) · [Troubleshooting](#troubleshooting) · [Development](#development) · [Limitations](#limitations) · [License](#license)

## Quick start

You need **Linux or WSL2** with Docker Engine and Compose v2. Everything else runs in containers. The stack uses host networking, so Docker Desktop may need extra setup and is not tested.

**1. Get the code and create `.env`**

```sh
git clone https://github.com/tehardian/Ares-Soar.git ares
cd ares
[ -f .env ] || cp .env.example .env

# Fill in random passwords and the encryption key
OWNER=$(openssl rand -hex 24); APP=$(openssl rand -hex 24)
sed -i \
  -e "s|^POSTGRES_PASSWORD=$|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" \
  -e "s|^ARES_OWNER_PASSWORD=$|ARES_OWNER_PASSWORD=$OWNER|" \
  -e "s|^ARES_APP_PASSWORD=$|ARES_APP_PASSWORD=$APP|" \
  -e "s|ares_owner:CHANGE_ME|ares_owner:$OWNER|" \
  -e "s|ares_app:CHANGE_ME|ares_app:$APP|" \
  -e "s|^ENCRYPTION_KEY=$|ENCRYPTION_KEY=$(openssl rand -base64 32)|" .env
```

Do this before the first start: the database passwords are set only once, when its volume is created. Keep `.env` private, and keep a copy of `ENCRYPTION_KEY`, because API keys saved in ARES cannot be read without it.

**2. Start it**

```sh
docker compose up -d --build
docker compose logs -f backend     # ready when it says "ares-backend listening"
```

The first start compiles the backend and takes several minutes.

**3. Create the first admin**

```sh
docker compose run --rm backend cargo run -- create-admin --username <name>
```

Then open **http://localhost:5173** and sign in.

**Stop it** with `docker compose down`. Your data stays. Adding `-v` deletes all of it.

## First steps in the UI

1. **Add a second user** under *Users and Roles*. A block request needs a different person to approve it, so one account is not enough to try the whole flow.
2. **Connect Wazuh** under *Integrations*: create a token, then follow the [Wazuh guide](docs/runbooks/wazuh.md).
3. **Add API keys** for the threat-intelligence providers on the same page, and an AI model under *AI Security Analyst*. All of these are optional.
4. **Allow a target** in the *Response Center*. Until an address is on the allowlist, every block request for it is refused.
5. **Build a playbook** under *Playbooks*; there is an example to start from.
6. **Turn on automatic incidents** under *Integrations* once the preview looks reasonable, and choose a playbook for them if you want one ([guide](docs/runbooks/automation.md)).
7. **Add a notification channel** on the same page to hear about waiting approvals ([guide](docs/integrations/notifications.md)).

## Screenshots

The data shown is made up for these pictures.

**An incident**, with its events and timeline

![Incident page with linked events, timeline and details](docs/images/incident.png)

**The Response Center**, where an admin decides

![Response Center with two requests awaiting approval](docs/images/response.png)

**Playbooks**

![List of playbooks with their steps](docs/images/playbooks.png)

## User flow

### The whole program at a glance

```mermaid
flowchart TD
    A["<b>1. Set up</b> (admin, once)<br/>Users, Wazuh, allowlist, playbooks,<br/>automation and notifications"]
    A --> B["<b>2. Detect</b> (ARES)<br/>A Wazuh alert is stored as an event.<br/>ARES or an analyst opens an incident"]
    B --> C["<b>3. Investigate</b> (analyst or playbook)<br/>IP lookups, risk score, AI summary, evidence"]
    C --> D{Block needed?}
    D -- Yes --> E["<b>4. Request</b> (analyst, AI or playbook)<br/>ARES checks the policy first"]
    E --> F{"<b>5. Decide</b> (admin)"}
    F -- Approve --> G["<b>6. Respond</b> (ARES)<br/>Simulated block, then verification.<br/>An admin can roll it back"]
    D -- No --> H["<b>7. Close</b> (analyst)<br/>Record the verdict and close the incident"]
    F -- Reject --> H
    G --> H
    H --> I["<b>8. Measure</b><br/>Metrics and audit log"]
    B -.-> N(["Telegram, Slack or Jira"])
    E -. waiting for approval .-> N
```

ARES can do steps 2 to 4 by itself. Step 5 is always a person. The next two diagrams show the details.

### From an alert to a closed incident

```mermaid
flowchart TD
    A[Wazuh sends an alert] --> B[ARES stores it as an event]
    B --> C{Automatic incidents on<br/>and alert serious enough?}
    C -- No --> D[Analyst sees it in Live Monitoring<br/>and opens an incident]
    C -- Yes --> E[ARES opens an incident<br/>or adds the alert to a matching one]
    E --> F{Did an admin choose<br/>an automatic playbook?}
    F -- Yes, new incident --> G[ARES starts it after one minute]
    F -- No --> H
    D --> H[Analyst investigates:<br/>events, IP lookups, risk, AI summary, evidence]
    G --> H
    H --> I{Is a block needed?}
    I -- Yes --> J[Block request<br/>see the next diagram]
    I -- No --> K
    J --> K[Analyst records the verdict:<br/>true positive, false positive or benign]
    K --> L[Incident resolved, then closed]
```

### How a block is decided

```mermaid
flowchart TD
    A[Analyst or admin asks by hand] --> P
    B[The AI proposes, when asked] --> P
    C[A playbook reaches its block step] --> P
    P{Policy check:<br/>target on the allowlist<br/>and not protected?}
    P -- No --> X[Refused, with the reason]
    P -- Yes --> W[Waits in the Response Center]
    W -.-> N[Notification to<br/>Telegram, Slack or Jira]
    W --> Q{An admin decides}
    Q -- Reject --> Y[Rejected and recorded]
    Q -- Approve --> R[Policy is checked again]
    R -- Fails --> X
    R -- Passes --> S[Simulated block runs]
    S --> V{Verification passes?}
    V -- Yes --> T[Verified: an admin can roll it back]
    V -- No --> U[Marked as failed, never as successful]
```

A person can never approve their own request, so a block normally involves two people. The exception is a playbook that ARES started by itself: ARES is then the requester, and any admin may approve, including the one who chose that playbook. The audit log records when that happens.

### What each role does

| | Read-only | Analyst | Admin |
|---|:---:|:---:|:---:|
| View events, incidents, playbooks and metrics | ✓ | ✓ | ✓ |
| Open the pages for AI, threat intelligence, evidence, responses and integrations | | ✓ | ✓ |
| Work on incidents, add evidence, read the audit log | | ✓ | ✓ |
| Look up IPs, ask for an AI summary or proposal | | ✓ | ✓ |
| Start a playbook, request a block | | ✓ | ✓ |
| Approve, reject or roll back a block | | | ✓ |
| Build playbooks and manage the target allowlist | | | ✓ |
| Manage users, integrations, AI models and automation | | | ✓ |

The menu shows only the pages a role can open, and the server refuses the rest.

## Features

**Detect and organize**
- **Wazuh alerts** arrive through a small forwarder script ([setup guide](docs/runbooks/wazuh.md)).
- **Automatic incidents** group repeated alerts from the same host and source IP. Off by default, with an hourly limit and a preview of what the last 24 hours would have produced ([guide](docs/runbooks/automation.md)).
- **Incidents** have a status, severity, owner, verdict, comments and a timeline.
- **Hosts, IPs and an attack graph** are built from the events received.

**Investigate**
- **IP lookups** with VirusTotal, AlienVault OTX and AbuseIPDB.
- **Risk score** that lists the points behind it, plus MITRE ATT&CK techniques and related events.
- **AI summaries** from a model you choose: Claude, OpenAI, Gemini, DeepSeek, Groq, OpenRouter, a local Ollama, or any OpenAI-compatible address. They are labeled as assistance, never as evidence.
- **Evidence registry** that hashes files with SHA-256, checks them again on demand and keeps a chain of custody.

**Respond**
- **Playbooks** combine IP lookups, conditions, an AI summary, a Shuffle call and one block request. Build them in the UI, or describe one in plain words and let the AI draft it for you to check.
- **Automatic playbook:** an admin can choose one that ARES starts on each incident it opens, up to a daily limit.
- **Response Center** for approvals, verification and rollback.
- **Outgoing notifications** to Telegram, Slack and Jira Cloud. Choose the events for each channel; decisions stay in ARES.
- **Connectors** send an incident to TheHive, Cortex or Shuffle.

**Measure**
- Time to detect, time to resolve, response and rollback success, and false-positive rate. Each value shows its sample size, or why there is none yet.

The interface comes in dark and light themes, in English and Indonesian.

## Integrations

All of them are optional. One you have not set up shows as *not configured* and does not affect the rest.

| Service | What ARES uses it for | How to set it up |
|---|---|---|
| Wazuh | Source of alerts | [Wazuh guide](docs/runbooks/wazuh.md) |
| TheHive | Export an incident as a case | [TheHive guide](docs/integrations/thehive.md) |
| Cortex | Run an analyzer on an incident's IP | [Cortex guide](docs/integrations/cortex.md) |
| Shuffle | Send an incident to a workflow, by hand or from a playbook | [Shuffle guide](docs/integrations/shuffle.md) |
| Telegram, Slack, Jira Cloud | Notifications about waiting approvals, incidents and failures | [Notifications guide](docs/integrations/notifications.md) |
| VirusTotal, AlienVault OTX, AbuseIPDB | IP lookups | Create an account with the provider, copy its API key, and add it under *Integrations* |
| AI model | Summaries, block proposals and playbook drafts | Add a profile under *AI Security Analyst* |

Analysts who use TheHive, Cortex and Shuffle from an incident: see the [analyst guide](docs/integrations/analyst.md).

**What leaves your machine:** IP addresses go to the lookup providers. Incident data goes to the AI model and to TheHive, Cortex or Shuffle, when someone uses them or a playbook does. For an automatic playbook, the settings card lists the destinations before you save. Notifications go to the channels an admin adds, without IP addresses or incident titles unless switched on.

## Configuration

Most settings are made in the UI by an admin and apply at once. `.env` holds what ARES needs to start:

| Variable | Meaning |
|---|---|
| `POSTGRES_PASSWORD`, `ARES_OWNER_PASSWORD`, `ARES_APP_PASSWORD` | Database passwords, used when the database is first created |
| `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `REDIS_URL` | Connections. The first uses a limited account, the second the owner account |
| `ENCRYPTION_KEY` | Encrypts API keys saved in the UI. Without it, keys can come only from `.env` |
| `FRONTEND_ORIGIN` | Address of the web interface |
| `TRUSTED_PROXIES` | Proxies whose client address ARES believes |
| `TEST_*` | Separate database and Redis for the tests |

Integration keys can also be set in `.env`. A value saved in the UI takes priority. [.env.example](.env.example) lists every variable.

## How it works

```mermaid
flowchart LR
    W[Wazuh] -- alerts --> B
    U[Browser<br/>React + TypeScript] <--> B[ARES backend<br/>Rust, Axum, Tokio]
    B <--> P[(PostgreSQL<br/>data and playbook queue)]
    B <--> R[(Redis<br/>sessions and login limits)]
    B --> T[VirusTotal, OTX,<br/>AbuseIPDB]
    B --> A[AI model<br/>of your choice]
    B --> C[TheHive, Cortex,<br/>Shuffle]
```

| Path | Contents |
|---|---|
| `backend/` | API, playbook runner and tests |
| `frontend/` | Web interface |
| `migrations/` | Database schema, applied when the backend starts |
| `integrations/wazuh/` | Forwarder that runs on the Wazuh manager |
| `deployment/` | Docker Compose services and database roles |
| `docs/` | Setup guides and the design document of each feature |

[project.md](project.md) is the original plan. It describes some things that are not built.

### Safety rules

- Every response action needs a server-side policy check, an allowlisted target and an admin's approval.
- The AI can propose a block but cannot approve one. Its text is never treated as evidence.
- Once an incident is marked false positive or benign, neither the AI nor a playbook can request a block on it.
- An action counts as successful only after verification.
- The audit log is append-only: the application's database account cannot change or delete entries.
- API keys are encrypted in the database and never shown again after saving.
- A playbook step interrupted by a restart is marked as such and never repeated by itself.

Use ARES only on systems you own or are authorized to test.

**Found a security problem?** Please report it privately through the repository's *Security* tab instead of opening a public issue.

## Operations

**Back up** the database, which also holds the evidence files. Store `.env` separately: without its `ENCRYPTION_KEY`, the API keys in the backup cannot be read.

```sh
docker compose exec -T postgres pg_dump -U postgres -Fc ares > ares-backup.dump
```

**Restore** into a new installation, after step 1 of the quick start and before the backend's first start:

```sh
docker compose up -d --wait postgres
docker compose exec -T postgres pg_restore -U postgres -d ares < ares-backup.dump
```

**Update** after making a backup. Database changes are applied when the backend starts.

```sh
git pull
docker compose up -d --build
docker compose restart backend frontend
```

## Troubleshooting

| What you see | What to do |
|---|---|
| The page opens but shows errors right after the first start | The backend is still compiling. Follow it with `docker compose logs -f backend` |
| `/ready` returns 503 | It names the part that is down. Check `docker compose ps` |
| *password authentication failed* in the backend log | The passwords in `.env` changed after the database was created. Put the original ones back |
| **Approve** is missing or refused | You need an admin account, and you cannot approve your own request |
| A block request is refused | Add the address to the target allowlist in the *Response Center* |
| No alerts arrive from Wazuh | See the checks in the [Wazuh guide](docs/runbooks/wazuh.md) |
| An automatic playbook did not start | The incident's timeline gives the reason |
| *connection failed* when testing TheHive, Cortex or Shuffle | Use the `http://` address from the guide. ARES does not accept self-signed certificates |

## Development

Run the backend and frontend directly for faster rebuilds. On Ubuntu:

```sh
sudo apt install -y build-essential pkg-config libatomic1   # plus Rust (rustup) and Node LTS
docker compose up -d postgres redis

cd backend && cargo run                      # http://127.0.0.1:18080
cd frontend && npm install && npm run dev    # http://localhost:5173, in a second terminal
```

| Service | Address |
|---|---|
| Web interface | `localhost:5173` |
| Backend | `127.0.0.1:18080` (`/health`, `/ready`) |
| PostgreSQL | `127.0.0.1:15432` |
| Redis | `127.0.0.1:16379` |

Run the checks before you send a change. The tests need PostgreSQL and Redis running, use their own `ares_test` database, and call no outside service.

```sh
set -a; . ./.env; set +a     # the tests read their database settings from the environment
cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd ../frontend && npm run build
```

GitHub Actions runs the same checks on every push to `main` and every pull request.

<details>
<summary>Without installing Rust or Node</summary>

```sh
docker compose build backend     # once; creates the ares-rust-dev image
docker run --rm -it --network host -v "$PWD":/w -w /w/backend --env-file .env \
  -v ares_cargo:/usr/local/cargo/registry -v ares_target:/target -e CARGO_TARGET_DIR=/target \
  ares-rust-dev cargo test
docker run --rm -it -v "$PWD/frontend":/app -w /app node:lts sh -c "npm install && npm run build"
```
</details>

### Contributing

Issues and pull requests are welcome. For a larger change, open an issue first so the approach can be discussed.

- Add tests for behavior you change. Anything that touches response actions must keep the [safety rules](#safety-rules).
- Text shown in the UI needs an Indonesian translation in `frontend/src/i18n.ts`; the build fails without it.
- Never commit `.env`, API keys or real logs.

## Limitations

- **No real containment.** `block-ip` is a simulation.
- **Wazuh is the only alert source.**
- **TheHive, Cortex, Shuffle, Slack and Jira** have been tested only against simulated servers. The guides follow each product's official documentation; please report anything that does not match.
- **Development setup only.** The containers run development servers without TLS and listen on localhost. Do not expose them to the internet.
- **Notifications only go out**, to Telegram, Slack and Jira Cloud. Approvals happen in ARES.

## License

ARES SOAR is open source under the [Apache License 2.0](LICENSE). You may use, change and share it, including commercially, as long as you keep the license and copyright notices. It comes without any warranty.

Copyright 2026 the ARES SOAR contributors.
