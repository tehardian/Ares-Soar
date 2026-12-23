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

## Environment
Files live in `D:\ares`; run cargo, npm and docker from WSL Ubuntu-24.04 at `/mnt/d/ares`
(native Docker Engine, not Docker Desktop). Ports: Postgres 15432, Redis 16379, backend 18080 (8080 belongs to another project), Vite 5173.
Tests use the `ares_test` database and Redis db 1 (`TEST_*` vars in `.env`).

## Commands (from /mnt/d/ares in WSL)
```
docker compose up -d postgres redis                      # whole stack in Docker: README "Everything in Docker"
cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cd backend && cargo run                                   # serves :18080, runs migrations first
cd backend && cargo run -- create-admin --username <name> # prompts for password
cd frontend && npm install && npm run dev                 # :5173, proxies /api to :18080
cd frontend && npm run build                              # tsc --noEmit + vite build
```
Until `build-essential` and `libatomic1` are installed in WSL, run cargo in the `ares-rust-dev`
container and npm in `node:lts` (see README).
