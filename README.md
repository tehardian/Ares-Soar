# ARES SOAR

Adaptive Response & Evidence-driven Security: an independent, local-lab SOAR portfolio project.
Plan and scope: [project.md](project.md).

**Phase 1 (foundation):** Rust/Axum API with server-side sessions, three roles (`admin`, `analyst`,
`read_only`), an append-only audit log, PostgreSQL and Redis, plus a React SOC shell.
No integrations, incidents or response actions yet.

## Prerequisites (WSL2 Ubuntu 24.04)
- Docker Engine with compose v2 (the distro's own engine, not Docker Desktop).
- `sudo apt install -y build-essential pkg-config libatomic1`
- Rust via rustup; Node LTS via nvm.

## Run locally (from `/mnt/d/ares` in WSL)
```sh
cp .env.example .env        # fill passwords and the CHANGE_ME parts of the URLs
docker compose -f deployment/docker-compose.yml up -d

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
