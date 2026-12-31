# ARES SOAR

Full plan, scope and roadmap: @project.md

## Rules
- Independent portfolio project. Keep it separate from other projects.
- Never put real secrets in source control. `.env` stays out of Git; only `.env.example` is committed.
- Optional integrations must report `not_configured` and never crash startup.
- No response action runs without a server-side policy check, an approval gate and a target allowlist. Default to dry-run.
- A remediation is not successful until verification passes.
- The UI shows empty states instead of made-up metrics.
- Never run `docker compose down -v` unless explicitly asked.
- Use context7 for Axum / Tokio / SQLx / React API docs instead of answering from memory.

## Docs
Design docs and plans go in `docs/design/specs/` and `docs/design/plans/`, named `YYYY-MM-DD-<topic>`.

## Environment
Run cargo, npm and docker from Linux or WSL2 at the repository root
(native Docker Engine, not Docker Desktop). Ports: Postgres 15432, Redis 16379, backend 18080, Vite 5173.
Machine-specific paths belong in `CLAUDE.local.md`, which is not committed.
Tests use the `ares_test` database and Redis db 1 (`TEST_*` vars in `.env`).

## Commands (from the repository root)
```
docker compose up -d postgres redis                      # whole stack in Docker: README "Quick start"
set -a; . ./.env; set +a                                  # cargo test reads TEST_* from the environment
cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd backend && cargo run                                   # serves :18080, runs migrations first
cd backend && cargo run -- create-admin --username <name> # prompts for password
cd frontend && npm install && npm run dev                 # :5173, proxies /api to :18080
cd frontend && npm run build                              # tsc --noEmit + vite build
```
Until `build-essential` and `libatomic1` are installed in WSL, run cargo in the `ares-rust-dev`
container and npm in `node:lts` (see README).
