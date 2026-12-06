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

## Commands (backend, once it exists)
```
cd backend && cargo fmt --check && cargo check && cargo test
docker compose -f deployment/docker-compose.yml up -d --build
```
