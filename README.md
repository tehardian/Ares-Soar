# ARES SOAR

Adaptive Response & Evidence-driven Security: an independent, local-lab SOAR portfolio project.
Plan and scope: [project.md](project.md).

## What works today
| Phase | Feature |
|---|---|
| 1 Foundation | Rust/Axum API with server-side sessions, roles `admin` / `analyst` / `read_only`, an append-only audit log, PostgreSQL + Redis, and the React SOC shell |
| 2 Core SOC | Normalized events, the incident lifecycle and timeline, comments, assignment, and the integration status page |
| 3 Wazuh | Push ingestion through the `custom-ares` forwarder (see [docs/runbooks/wazuh.md](docs/runbooks/wazuh.md)) |
| Automatic incidents | Off until an admin switches it on. Serious Wazuh alerts open an incident, and later alerts with the same host and source IP (or host and rule) join it. An hourly limit, a preview over the last 24 hours, and respect for incidents marked false positive keep it quiet. By default nothing else happens. An admin may also choose one playbook that ARES starts a minute after it opens an incident, up to a daily limit; ARES is then the requester of its dry-run block, and any admin decides |
| 4 Intelligence | IP enrichment (VirusTotal, OTX, AbuseIPDB), ATT&CK mapping, explainable risk, and related events |
| 5 Response | Dry-run `block-ip` playbook: policy check, target allowlist, approval by a second admin, verification, and rollback |
| AI proposals | On request, the active AI model may propose one dry-run block for an allowlisted IP on the incident, with its reason and cited events. It waits for a second person like any other request; the AI cannot approve. On an incident marked false positive or benign, neither the AI nor a playbook can get a block; only a request made by hand |
| Playbooks | Admins build ordered steps in the UI: threat-intel lookup, condition (severity or IP verdict), AI summary, Shuffle, and one dry-run block. An admin can also describe a playbook in plain words and have the active AI model fill in the editor; the server checks the steps and nothing is saved until the admin does it. Analysts start one on an incident. The backend carries it out with PostgreSQL as the queue, so a run survives a restart; a step cut off by one is marked `interrupted` and never repeated by itself. A block waits for a second admin and the run goes on only after verification |
| 6 Evidence & AI | Evidence registry: files hashed (SHA-256) at collection, re-verified on demand, append-only chain of custody, downloads served as opaque attachments. Optional AI summaries by a model profile an admin picks on the AI Security Analyst page (Claude, OpenAI, Gemini, DeepSeek, Groq, OpenRouter, a local Ollama and others, or any OpenAI-compatible address; `ANTHROPIC_API_KEY` is used while none is active), recorded on the timeline as assistance, never evidence |
| 7 Analytics | `GET /api/metrics`: MTTD, MTTR, response success, rollback success (failed rollbacks are recorded) and false-positive rate (from each incident's disposition), measured from ARES records with their sample size, or null with the reason |
| Connectors | From an incident: export to TheHive as a case, run a Cortex analyzer on one of its IPs, or send it to a Shuffle workflow webhook. Each lands on the timeline and audit log; none runs a response action |
| Inventory | Agents (hosts), Network Monitoring (IPs) and the Attack Graph, derived from ingested events |
| Settings | Admins configure threat-intel keys, TheHive, Cortex and Shuffle and create the Wazuh token on the Integrations page; keys are encrypted with `ENCRYPTION_KEY` (the Wazuh token is kept only as a hash) and override `.env` |
| Appearance | Dark (default) or light theme, and English (default) or Bahasa Indonesia, from the top bar or Settings; stored per browser, and used on the sign-in page too. Times are shown in the browser's time zone with its name; ARES stores and sends UTC. Translations are in `frontend/src/i18n.ts` |

Specs for each phase are in [docs/superpowers/specs](docs/superpowers/specs). No response action
touches a real system yet. Not built: Neo4j (relationship queries run fine in PostgreSQL so far) and
real containment; the TheHive, Cortex and Shuffle connectors are tested against mocks only.

## Prerequisites (WSL2 Ubuntu 24.04)
- Docker Engine with compose v2 (the distro's own engine, not Docker Desktop).
- `sudo apt install -y build-essential pkg-config libatomic1`
- Rust via rustup; Node LTS via nvm.

## Run locally (from `/mnt/d/ares` in WSL)
```sh
cp .env.example .env        # fill passwords, the CHANGE_ME parts of the URLs, and
                            # ENCRYPTION_KEY (openssl rand -base64 32) to store API keys in ARES
docker compose up -d postgres redis

cd backend
cargo run -- create-admin --username <you>   # once; prompts for a 12+ char password
cargo run                                    # http://127.0.0.1:18080 (migrates on start)

cd ../frontend
npm install
npm run dev                                  # http://localhost:5173
```
Postgres: `127.0.0.1:15432` (databases `ares`, `ares_test`). Redis: `127.0.0.1:16379`.
The init script creates the `ares_owner` (migrations) and `ares_app` (runtime) roles only on the
first start of an empty volume.

Health: `GET /health` (process) and `GET /ready` (Postgres + Redis; 503 names the failing one).

## Tests
```sh
cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd frontend && npm run build
```
Integration tests use the `ares_test` database and Redis db 1 from the `TEST_*` variables in `.env`.

## Everything in Docker
Postgres, Redis, the backend (`cargo run`) and the Vite dev server, from the repository root in WSL
(the root `compose.yaml` includes `deployment/docker-compose.yml`):
```sh
docker compose up -d --build                     # UI: http://localhost:5173
docker compose run --rm backend cargo run -- create-admin --username <you>   # once
docker compose logs -f backend frontend
docker compose down                              # stop (keeps data)
```
Backend and frontend use host networking, so the `127.0.0.1` URLs in `.env` work unchanged. The backend
always listens on 18080 here, whatever `APP_PORT` says. The first start compiles the backend, which takes a few minutes.

## Without build-essential (no sudo)
Rust and Node can run in containers instead:
```sh
printf 'FROM rust:1\nRUN rustup component add clippy rustfmt\n' | docker build -t ares-rust-dev -
docker run --rm -it --network host -v "$PWD":/w -w /w/backend --env-file .env \
  -v ares_cargo:/usr/local/cargo/registry -v ares_target:/target -e CARGO_TARGET_DIR=/target \
  ares-rust-dev cargo test
docker run --rm -it --network host -v "$PWD/frontend":/app -w /app node:lts npm run dev -- --host 127.0.0.1
```

Do not run `docker compose ... down -v` unless you mean to delete all ARES data.
