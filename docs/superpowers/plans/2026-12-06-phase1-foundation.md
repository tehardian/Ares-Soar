# Phase 1 Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A running ARES backend (Axum) with Postgres, Redis, session login, three roles and an append-only audit log, plus a React SOC shell that logs in and shows the audit log.

**Architecture:** There is one Rust crate in `backend/`. The binary either serves HTTP or runs the `create-admin` subcommand. Migrations run at startup through an owner database connection; requests are served through a limited `ares_app` connection. Sessions live in Redis behind an httpOnly cookie. The frontend is Vite + React, and in development it proxies `/api` to the backend so the session cookie stays same-origin.

**Tech Stack:** Rust stable 1.100, axum 0.8, tokio, sqlx (postgres, rustls, migrate, uuid, chrono, json), redis (tokio-comp, connection-manager), tower-http, tracing, thiserror, argon2, rand, sha2, base64, clap, dotenvy, serde. React 18, TypeScript, Vite, react-router-dom.

**Spec:** `docs/superpowers/specs/2026-12-06-phase1-foundation-design.md`

## Global Constraints
- Files live in `D:\ares`; run cargo, npm and docker from WSL Ubuntu-24.04 at `/mnt/d/ares`, against the native Docker Engine.
- Ports: Postgres `127.0.0.1:15432`, Redis `127.0.0.1:16379`, backend `8080`, Vite `5173`. Never 5432, 3000 or 4000.
- No default or hardcoded credentials. `.env` stays out of Git; `.env.example` has empty secret values.
- `APP_ENV` is required: `development`, `production` or `test`. Only `production` sets the cookie's `Secure` flag.
- Roles: `admin`, `analyst`, `read_only`. Every check runs on the server.
- `audit_log`: `ares_app` has SELECT and INSERT only. Triggers reject UPDATE, DELETE and TRUNCATE.
- Session: 8 h idle TTL and 12 h absolute cap. Cookie `ares_session`: HttpOnly, SameSite=Strict, Path=/.
- Login limits: 5 failures per username+IP and 30 per IP, per 15 minutes. Exceeding either returns 429 and is audited as `login_blocked`.
- Passwords: 12 to 128 characters, hashed with Argon2id. Never logged or audited.
- The UI shows no fabricated metrics, only empty states.
- Body limit 64 KB, request timeout 15 s.
- Gate: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` passes before every commit from Task 2 on.

## Review Focus
1. **Session cookie sent after the user is deactivated:** the next request returns 401, because deactivation revokes all of the user's sessions. Test in Task 7.
2. **Spoofed `X-Forwarded-For` from an untrusted peer:** it is ignored and the peer IP is used. Test in Task 4.
3. **Login with a username that differs only in case:** it matches the same user, because the column is `citext`. Test in Task 5.
4. **An admin demoting or deactivating themselves:** returns 400 and nothing changes. Test in Task 7.
5. **Redis down while logged in:** authenticated routes return 503, never 401 or 500 with leaked detail, and `/ready` names Redis. Test in Task 3 (`/ready`) and Task 5 (extractor maps Redis errors to `AppError::Unavailable`).

---

### Task 1: Repository skeleton and local services

**Files:**
- Create: `.gitignore` (`target/`, `node_modules/`, `dist/`, `.env`, `.env.*` but not `.env.example`)
- Create: `.env.example`
- Create: `deployment/docker-compose.yml`
- Create: `deployment/initdb/01-roles.sh`
- Create: `README.md` (prerequisites, `cp .env.example .env`, compose up, `cargo run`, `create-admin`, `npm run dev`)

**Interfaces:**
- Produces:
  - Databases `ares` and `ares_test`, both owned by `ares_owner`, with `ares_app` allowed to connect.
  - Env var names used by every later task: `APP_ENV APP_HOST APP_PORT FRONTEND_ORIGIN TRUSTED_PROXIES DATABASE_URL MIGRATION_DATABASE_URL REDIS_URL POSTGRES_PASSWORD ARES_OWNER_PASSWORD ARES_APP_PASSWORD WAZUH_BASE_URL WAZUH_USERNAME WAZUH_PASSWORD SHUFFLE_BASE_URL THEHIVE_BASE_URL CORTEX_BASE_URL VIRUSTOTAL_API_KEY OTX_API_KEY ABUSEIPDB_API_KEY`
  - Tests use `TEST_DATABASE_URL` and `TEST_MIGRATION_DATABASE_URL` (pointing at `ares_test`) and `TEST_REDIS_URL` (Redis database 1).

- [ ] **Step 1:** Compose services:
  - `postgres:16-alpine`: port `127.0.0.1:15432:5432`, named volume `ares_pgdata`, `./initdb` mounted at `/docker-entrypoint-initdb.d`, healthcheck `pg_isready`.
  - `redis:7-alpine`: port `127.0.0.1:16379:6379`, `--appendonly yes`, healthcheck `redis-cli ping`.
  - Both read passwords from `../.env` via `env_file`.
- [ ] **Step 2:** `01-roles.sh` (`set -eu`, uses `psql -v ON_ERROR_STOP=1`):
  - Create login roles `ares_owner` and `ares_app` with passwords from `$ARES_OWNER_PASSWORD` and `$ARES_APP_PASSWORD`.
  - Create databases `ares` and `ares_test`, owned by `ares_owner`.
  - `GRANT CONNECT` on both to `ares_app`.
  - In each database: `REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT USAGE ON SCHEMA public TO ares_app;`
  - The roles must exist before the migration in Task 3 references `ares_app`.
- [ ] **Step 3: Verify.** Run `cp .env.example .env`, fill in three random passwords, then run `docker compose -f deployment/docker-compose.yml up -d` and `docker compose -f deployment/docker-compose.yml ps`.
  Expected: both services are `healthy`. `psql postgresql://ares_app:…@127.0.0.1:15432/ares -c 'select 1'` returns 1, and `redis-cli -p 16379 ping` returns PONG (or the same via `docker exec`).
- [ ] **Step 4:** Commit: `chore: repo skeleton, compose for postgres and redis`.

### Task 2: Backend crate, config, errors, `/health`

**Files:**
- Create: `backend/Cargo.toml` (package `ares-backend`, edition 2021)
- Create: `backend/src/main.rs`, `backend/src/lib.rs`, `backend/src/config.rs`, `backend/src/error.rs`, `backend/src/app.rs`
- Test: unit tests inline in `config.rs` and `error.rs`; `backend/tests/common/mod.rs`; `backend/tests/health.rs`

**Interfaces:**
- Produces:
  - `pub struct Secret(String)`: `Debug` and `Display` print `"[REDACTED]"`; `fn expose(&self) -> &str`.
  - `pub enum AppEnv { Development, Production, Test }`
  - `pub struct Config { app_env: AppEnv, host: IpAddr, port: u16, frontend_origin: String, trusted_proxies: Vec<IpAddr>, database_url: Secret, migration_database_url: Secret, redis_url: Secret, integrations: Vec<IntegrationConfig> }`
  - `pub struct IntegrationConfig { name: &'static str, configured: bool }`: configured when every env var of its group is set and non-empty.
    - Groups: `wazuh` = `WAZUH_BASE_URL`, `WAZUH_USERNAME`, `WAZUH_PASSWORD`; `shuffle`, `thehive`, `cortex` = their base URL; `virustotal`, `otx`, `abuseipdb` = their API key.
  - `Config::from_env() -> Result<Config, ConfigError>` reads `std::env`. `Config::from_map(&HashMap<String,String>)` is the testable core.
  - `pub enum AppError { BadRequest(String), Unauthorized, Forbidden, NotFound, Conflict(String), TooManyRequests, Unavailable(&'static str), Internal(anyhow::Error) }` with `IntoResponse` returning JSON `{ "error": "<snake_case_variant>", "message": "<text>" }`.
    - Status codes: 400, 401, 403, 404, 409, 429, 503, 500.
    - `Internal` logs the full error with `tracing::error!` and returns the message `"internal error"`.
  - `pub struct AppState { config: Arc<Config>, db: PgPool, redis: redis::aio::ConnectionManager }`: the type is defined here, and Task 3 fills the pools.
  - `pub fn router(state: AppState) -> axum::Router`, with `TimeoutLayer` 15 s, `RequestBodyLimitLayer` 64 KB and `TraceLayer`.
  - `GET /health` → 200 `{"status":"ok"}`.

- [ ] **Step 1: Failing tests** in `config.rs`:
  - `missing_app_env_fails`: `from_map` without `APP_ENV` returns an error that mentions `APP_ENV`.
  - `bad_app_env_fails`: `APP_ENV=staging` returns an error.
  - `optional_integrations_not_configured`: a map with only the required vars gives every integration `configured == false` and returns `Ok`.
  - `wazuh_partial_is_not_configured`: only `WAZUH_BASE_URL` set gives `configured == false`.
  - `secret_debug_redacted`: `format!("{:?}", Secret("x".into())) == "[REDACTED]"`.
- [ ] **Step 2:** `cargo test`. Expected: FAIL (does not compile).
- [ ] **Step 3:** Implement `config.rs`, `error.rs` and `app.rs`. `main.rs` does three things: `dotenvy::dotenv().ok()`, initialise JSON `tracing_subscriber` with an `EnvFilter` defaulting to `info`, and print the `ConfigError` and exit with code 1 when config fails.
- [ ] **Step 4:** Error mapping test `internal_hides_detail`: the body of `AppError::Internal(anyhow!("db password=xyz"))` doesn't contain `xyz`.
- [ ] **Step 5:** `tests/common/mod.rs` exposes `pub async fn test_app() -> (axum::Router, AppState)`. It builds the config from the `TEST_*` vars with `APP_ENV=test` and `TRUSTED_PROXIES=127.0.0.1`, runs the migrations (from Task 3 on), and sets `MockConnectInfo(SocketAddr::from(([127,0,0,1], 40000)))`.
  - Test `health_ok`: `GET /health` returns 200.
- [ ] **Step 6:** Run the gate. Expected: PASS.
- [ ] **Step 7:** Commit: `feat(backend): config, errors, health endpoint`.

### Task 3: Database, migration 0001, Redis, `/ready`

**Files:**
- Create: `migrations/0001_users_audit.sql`
- Create: `backend/src/db.rs`
- Modify: `backend/src/app.rs`, `backend/src/main.rs`
- Test: `backend/tests/ready.rs`, `backend/tests/audit_immutable.rs`

**Interfaces:**
- Produces:
  - `db::migrate(owner_url: &Secret) -> Result<()>` runs `sqlx::migrate!("../migrations")` over a short-lived owner pool, then closes it.
  - `db::connect(url: &Secret) -> Result<PgPool>` with max 10 connections and a 5 s acquire timeout.
  - `GET /ready` → 200 `{"status":"ready"}`, or 503 `{"error":"unavailable","message":"postgres"|"redis"}`.
- Migration contents:
  - `CREATE EXTENSION IF NOT EXISTS citext`.
  - `users(id uuid PK default gen_random_uuid(), username citext unique not null, password_hash text not null, role text not null check (role in ('admin','analyst','read_only')), is_active bool not null default true, created_at timestamptz not null default now(), updated_at timestamptz not null default now())`.
  - `audit_log(id bigserial PK, at timestamptz not null default now(), actor_user_id uuid null references users(id), actor_username text not null, action text not null, target_type text null, target_id text null, outcome text not null check (outcome in ('success','failure','denied')), source_ip inet null, details jsonb not null default '{}')`, plus `index on audit_log(at desc)`.
  - `CREATE FUNCTION audit_log_immutable() ... RAISE EXCEPTION 'audit_log is append-only'`. Attach it as a row trigger `BEFORE UPDATE OR DELETE` and a statement trigger `BEFORE TRUNCATE`.
  - `GRANT SELECT, INSERT ON audit_log TO ares_app; GRANT USAGE ON SEQUENCE audit_log_id_seq TO ares_app; GRANT SELECT, INSERT, UPDATE ON users TO ares_app;`. `ares_app` gets no DELETE on users; accounts are deactivated, not removed.

- [ ] **Step 1: Failing tests:**
  - `ready_ok`: `/ready` returns 200.
  - `ready_redis_down_503`: an `AppState` whose Redis points at `redis://127.0.0.1:1` returns 503 with message `redis`. Build it with a connection that fails lazily, or swap Redis for an `Option`, at the builder's choice, but the response must be exactly this.
  - `app_cannot_update_audit`: connect as `ares_app`, insert one row, then `UPDATE audit_log SET action='x'` errors.
  - `app_cannot_truncate_audit`: `TRUNCATE audit_log` as `ares_app` errors.
  - `owner_update_blocked_by_trigger`: as `ares_owner`, `UPDATE` errors with `append-only`.
- [ ] **Step 2:** `cargo test`. Expected: FAIL.
- [ ] **Step 3:** Implement. Startup order in `main`: config → `db::migrate` → app pool → Redis `ConnectionManager` → serve on `host:port` with `into_make_service_with_connect_info::<SocketAddr>()`. Startup fails with a clear log line if Postgres or Redis is unreachable.
- [ ] **Step 4:** Run the gate. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(backend): migrations, postgres and redis, readiness`.

### Task 4: Client IP and audit writer

**Files:**
- Create: `backend/src/client_ip.rs`, `backend/src/audit.rs`
- Test: inline unit tests in `client_ip.rs`; `backend/tests/audit_write.rs`

**Interfaces:**
- Produces:
  - `pub fn resolve_client_ip(peer: IpAddr, xff: Option<&str>, trusted: &[IpAddr]) -> IpAddr`.
  - `pub struct ClientIp(pub IpAddr)`: an axum extractor that uses `ConnectInfo<SocketAddr>` and the `x-forwarded-for` header together with `state.config.trusted_proxies`.
  - `pub struct AuditEntry<'a> { actor_user_id: Option<Uuid>, actor_username: &'a str, action: &'a str, target_type: Option<&'a str>, target_id: Option<String>, outcome: Outcome, source_ip: Option<IpAddr>, details: serde_json::Value }`
  - `pub enum Outcome { Success, Failure, Denied }`
  - `pub async fn record(db: &PgPool, e: AuditEntry<'_>) -> Result<(), AppError>`
  - Action names used later: `login_success login_failure login_blocked logout password_changed password_reset user_created user_role_changed user_activated user_deactivated audit_viewed admin_created_cli`.
- Algorithm: if `peer` isn't in `trusted`, return `peer`. Otherwise walk the XFF entries from right to left, skipping trusted addresses, and return the first untrusted one. If the header is missing or contains nothing parseable, return `peer`.

- [ ] **Step 1: Failing unit tests:**
  - `untrusted_peer_ignores_xff`: `resolve_client_ip(1.2.3.4, Some("9.9.9.9"), &[127.0.0.1]) == 1.2.3.4`
  - `trusted_peer_uses_xff`: `resolve_client_ip(127.0.0.1, Some("9.9.9.9"), &[127.0.0.1]) == 9.9.9.9`
  - `rightmost_untrusted_wins`: `resolve_client_ip(127.0.0.1, Some("6.6.6.6, 9.9.9.9, 127.0.0.1"), &[127.0.0.1]) == 9.9.9.9`
  - `garbage_xff_falls_back`: `resolve_client_ip(127.0.0.1, Some("nope"), &[127.0.0.1]) == 127.0.0.1`
- [ ] **Step 2:** Integration test `record_inserts_row`: call `record` with `action="test_event"` and a unique `actor_username`, then `SELECT` the row back and check `outcome='success'` and the `source_ip`.
- [ ] **Step 3:** Run tests (FAIL), implement, run the gate (PASS).
- [ ] **Step 4:** Commit: `feat(backend): client ip resolution and audit writer`.

### Task 5: Passwords, sessions, login/logout/me, rate limits

**Files:**
- Create: `backend/src/auth/mod.rs`, `auth/password.rs`, `auth/session.rs`, `auth/rate_limit.rs`, `auth/routes.rs`
- Create: `backend/src/users/model.rs` (the `Role` enum and `User` row only; the users routes come in Task 7)
- Test: `backend/tests/auth.rs`

**Interfaces:**
- Produces:
  - `pub enum Role { Admin, Analyst, ReadOnly }`: serde `snake_case`, matching the DB strings.
  - `pub struct User { id: Uuid, username: String, password_hash: String, role: Role, is_active: bool, created_at, updated_at }`
  - `password::hash(&str) -> Result<String>` (Argon2id with default params). `password::verify(&str, &str) -> bool`. `password::validate(&str) -> Result<(), AppError>` enforces 12 to 128 characters. `password::dummy_verify(&str)` checks against a hash computed once at startup.
  - `session::create(redis, &User) -> Result<String /*raw id*/>`: the raw ID is 32 bytes from `OsRng`, base64url without padding. Key `session:<sha256 hex>` holds JSON `{user_id, username, role, created_at}` with `EX 28800`. The hash is added to the set `user_sessions:<uid>`.
  - `session::load(redis, raw) -> Result<Option<SessionData>>`: returns `None` if the key is missing or `created_at` is older than 43200 s (12 h), in which case the key is deleted. Otherwise it refreshes the TTL to 28800.
  - `session::destroy(redis, raw)` and `session::revoke_all(redis, user_id)`, which deletes every key in the set and then the set.
  - `pub struct AuthUser { id: Uuid, username: String, role: Role, session_raw: String }`: an extractor that reads cookie `ares_session` and maps a missing or invalid session to 401 and a Redis error to 503. `AuthUser::require(&self, allowed: &[Role]) -> Result<(), AppError>` returns 403.
  - `rate_limit::check(redis, username, ip) -> Result<(), AppError::TooManyRequests>` reads `rl:u:<lower(username)>:<ip>` (limit 5) and `rl:ip:<ip>` (limit 30). `rate_limit::fail(...)` runs `INCR` on both and sets `EXPIRE 900` when the count is 1. `rate_limit::clear_user(...)` runs `DEL` on the user key.
  - Routes (all JSON):
    - `POST /api/auth/login {username,password}` → 200 `{id,username,role}` plus `Set-Cookie`, or 401 `invalid credentials`, or 429.
    - `POST /api/auth/logout` → 204 and a cookie with `Max-Age=0`.
    - `GET /api/auth/me` → `{id,username,role}`.
    - `POST /api/auth/password {current_password,new_password}` → 204. It revokes all the user's sessions, creates a fresh one and sets the new cookie.
  - Every state-changing request without `Content-Type: application/json` returns 415, via the `Json` extractor. Logout takes `Json<serde_json::Value>`, so the same check applies.
- Login flow: run `check` (on block: audit `login_blocked`, return 429) → look the user up (citext) → verify the password, or `dummy_verify` when the user is unknown → on failure or inactive user: `fail`, audit `login_failure` (with `details.reason`: `unknown_user`, `bad_password` or `inactive`; audit `actor_username` is the submitted name) → 401 → on success: `clear_user`, `create`, audit `login_success`, set the cookie (`Secure` only when `AppEnv::Production`).

- [ ] **Step 1: Failing tests.** Seed users with random `ares-test-<uuid>` names; every test that logs in uses a unique `X-Forwarded-For` IP.
  - `login_ok_sets_cookie`: 200, and `Set-Cookie` contains `ares_session=`, `HttpOnly` and `SameSite=Strict`, but not `Secure`.
  - `login_bad_password_401_and_audited`: 401, and the latest `audit_log` row for that username has `action='login_failure'` and `details->>'reason'='bad_password'`.
  - `login_unknown_user_same_body`: the body is byte-identical to the bad-password body.
  - `login_case_insensitive`: seed `Alice-<uuid>`, log in as the lowercase name: 200.
  - `login_inactive_401`.
  - `sixth_attempt_429`: 5 bad logins, then the 6th, even with the correct password, gets 429. There's a `login_blocked` audit row.
  - `me_requires_session`: no cookie → 401. With the cookie from login → 200 and the right role.
  - `logout_revokes`: after logout, the old cookie on `/me` → 401.
  - `session_absolute_cap`: write a session whose `created_at` is 12 h + 1 s in the past straight into Redis; `/me` → 401.
  - `password_change_revokes_others`: log in twice (cookies A and B), change the password using A. B on `/me` → 401, and the new cookie from the response → 200.
  - `password_too_short_400`.
  - `non_json_login_415`.
- [ ] **Step 2:** `cargo test --test auth`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the gate. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(backend): session auth, roles, login rate limits`.

### Task 6: `create-admin` CLI

**Files:**
- Modify: `backend/src/main.rs` (clap: no subcommand = serve; `create-admin --username <u> [--force]`)
- Create: `backend/src/cli.rs`
- Test: `backend/tests/cli.rs`

**Interfaces:**
- Consumes: `password::{validate,hash}`, `audit::record`, `db::migrate`, `db::connect`.
- Produces: `cli::create_admin(db: &PgPool, username: &str, password: &str, force: bool) -> Result<Uuid, AppError>`.
  - Returns `Conflict("admin already exists")` when an active admin exists and `force` is false, and `Conflict("username taken")` on a duplicate username.
  - On success it audits `admin_created_cli` with actor_username `system`. It never updates an existing row.
- The password comes from `rpassword::prompt_password` when stdin is a TTY, otherwise from the first line of stdin, so it never appears as a command argument.

- [ ] **Step 1: Failing tests:**
  - `creates_admin_and_audits`: with `force=true` (the test DB may already have admins), the returned ID's row has `role='admin'`, and an audit row exists.
  - `rejects_short_password`.
  - `force_never_modifies_existing`: create user X, then `create_admin(X, …, true)` → `Conflict`, and X's hash is unchanged.
- [ ] **Step 2:** Run tests (FAIL), implement, run the gate (PASS).
- [ ] **Step 3: Manual check.** `echo 'a-long-dev-password' | cargo run -- create-admin --username admin` prints the new ID. Running it a second time prints `admin already exists`.
- [ ] **Step 4:** Commit: `feat(backend): create-admin command`.

### Task 7: Users, audit list, integrations API

**Files:**
- Create: `backend/src/users/routes.rs`, `backend/src/audit_routes.rs`, `backend/src/integrations.rs`
- Test: `backend/tests/users.rs`, `backend/tests/audit_api.rs`

**Interfaces:**
- Consumes: `AuthUser`, `AuthUser::require`, `session::revoke_all`, `audit::record`, `password::*`.
- Produces:
  - `GET /api/users` (admin) → `[{id,username,role,is_active,created_at}]`, never including `password_hash`.
  - `POST /api/users` (admin) `{username, password, role}` → 201 with the user, or 409 on a duplicate. Username: 3 to 64 characters from `[A-Za-z0-9._-]`. Audits `user_created`.
  - `PATCH /api/users/{id}` (admin) `{role?, is_active?}` → 200. Rejects with 400 when the target is the caller and the change demotes or deactivates them. Any change runs `revoke_all` on the target and audits `user_role_changed` and/or `user_activated`/`user_deactivated`, with the old and new values in `details`.
  - `POST /api/users/{id}/password` (admin) `{new_password}` → 204. Runs `revoke_all` and audits `password_reset`.
  - `GET /api/audit?limit=&before_id=` (admin, analyst): `limit` defaults to 50 with a maximum of 200, ordered by `id desc`. Returns `{items:[…], next_before_id: Option<i64>}` and audits `audit_viewed`.
  - `GET /api/integrations` (any logged-in role) → `[{name, status: "configured"|"not_configured"}]`. Phase 1 makes no network calls.

- [ ] **Step 1: Failing tests:**
  - `read_only_forbidden_on_admin_routes`: a read_only user gets 403 on `GET /api/users`, `POST /api/users`, `PATCH`, `POST …/password` and `GET /api/audit`.
  - `analyst_can_read_audit_not_users`: 200 on `/api/audit`, 403 on `/api/users`.
  - `admin_creates_user_and_list_hides_hash`: the response body has no `password_hash` key.
  - `duplicate_username_409`.
  - `deactivate_revokes_sessions`: user U logs in, an admin sets `is_active=false`, and U's cookie on `/me` → 401.
  - `role_change_revokes_sessions`.
  - `admin_cannot_demote_self_400` and `admin_cannot_deactivate_self_400`: the DB row is unchanged.
  - `audit_pagination`: with `limit=2`, two items, and `next_before_id` set; the next page doesn't overlap.
  - `audit_limit_capped`: with `limit=10000`, at most 200 items.
  - `integrations_all_not_configured_in_test`.
- [ ] **Step 2:** Run tests (FAIL), implement, run the gate (PASS).
- [ ] **Step 3:** Commit: `feat(backend): users, audit and integrations API`.

### Task 8: Frontend shell and login

**Files:**
- Create: `frontend/` via `npm create vite@latest frontend -- --template react-ts`. Delete the template's demo assets and CSS.
- Create: `frontend/src/theme.css`, `src/api.ts`, `src/auth.tsx`, `src/Layout.tsx`, `src/nav.ts`, `src/pages/Login.tsx`, `src/pages/Placeholder.tsx`
- Modify: `frontend/vite.config.ts` (proxy `/api`, `/health` and `/ready` to `http://127.0.0.1:8080`; `server.port 5173`, `strictPort`), `src/main.tsx`, `src/App.tsx`

**Interfaces:**
- Consumes: the auth endpoints from Task 5.
- Produces:
  - `api<T>(path: string, init?: RequestInit): Promise<T>`: same-origin, always sends `Content-Type: application/json` when there's a body, throws `ApiError {status, error, message}`. A 401 on any call except `/api/auth/me` sends the user to `/login`.
  - `AuthProvider` and `useAuth(): {user: Me|null, loading, login(u,p), logout()}`, where `Me = {id, username, role: 'admin'|'analyst'|'read_only'}`.
  - `nav.ts` exports `NAV: {group: string; items: {label: string; path: string; phase: number; roles?: Role[]}[]}[]`, using exactly the six groups and seventeen items from `project.md` §5.
    - Phase per item: Overview, Users and Roles, Audit Logs and Settings are 1 (Settings is a placeholder). Live Monitoring and Incidents are 2. Integrations and Agents are 3. Threat Intelligence and Attack Graph are 4. Playbooks, Workflow Executions and Response Center are 5. AI Security Analyst, Digital Forensics and Evidence Registry are 6. Network Monitoring is 3.
    - `roles` limits Users and Roles to admin, and Audit Logs to admin and analyst.
- Palette tokens in `theme.css` `:root`:
  - `--bg #0b1220`, `--panel #111a2e`, `--panel-2 #16213a`, `--border #22304d`
  - `--text #e6edf7`, `--muted #8a9bb8`
  - `--blue #3b82f6`, `--cyan #22d3ee`, `--red #ef4444`, `--amber #f59e0b`, `--green #22c55e`
  - Font: `Inter, system-ui, sans-serif`, loaded through `@fontsource/inter`.
- Layout: a fixed 240 px sidebar with the groups and items (role-filtered), a top bar with a readiness dot (polls `/ready` every 30 s; green 200, red otherwise, with the failing dependency in the tooltip), username, role badge and a logout button, and the route outlet.

- [ ] **Step 1:** Scaffold, install `react-router-dom` and `@fontsource/inter`, and implement the files above. Unauthenticated routes redirect to `/login`. Phases 2 to 6 render `<Placeholder phase={n} />`, which says "Planned for Phase n" with no fake data.
- [ ] **Step 2: Verify.** `cd frontend && npx tsc --noEmit && npm run build`. Expected: exit code 0.
- [ ] **Step 3: Manual check.** With the backend running, `npm run dev`, open `http://localhost:5173`, and log in as the CLI admin. The shell renders and logout returns you to `/login`.
- [ ] **Step 4:** Commit: `feat(frontend): SOC shell, login, navigation`.

### Task 9: Overview, Audit Logs, Users pages

**Files:**
- Create: `frontend/src/pages/Overview.tsx`, `pages/AuditLogs.tsx`, `pages/Users.tsx`

**Interfaces:**
- Consumes: `api`, `useAuth`, `GET /ready`, `/api/integrations`, `/api/audit`, `/api/users`, `PATCH /api/users/{id}`, `POST /api/users`.

- [ ] **Step 1: Overview.** A readiness panel for Postgres and Redis, derived from `/ready`. An integrations panel lists each integration with a `not_configured` grey badge or a `configured` cyan badge. Incident, alert and MTTR tiles each show "No data yet: available after Phase 2/3", and no numbers.
- [ ] **Step 2: Audit Logs.** A dense table with columns time (local), actor, action, target, outcome (green `success`, red `failure`, amber `denied`), IP and details (collapsed JSON). Includes a "Load older" button using `next_before_id`, and an empty state.
- [ ] **Step 3: Users** (admin only). A table, a create form (username, password, role), role select and active toggle per row. The caller's own row disables the role and active controls. Server errors show inline.
- [ ] **Step 4: Verify.** Run `npx tsc --noEmit && npm run build`, then a manual smoke test:
  1. The admin creates an analyst.
  2. The analyst logs in in a private window and sees Audit Logs but not Users.
  3. The admin deactivates the analyst.
  4. The analyst's next click lands on `/login`.
  5. The audit log shows each step.
- [ ] **Step 5:** Commit: `feat(frontend): overview, audit logs, users pages`.

### Task 10: Final verification and docs

**Files:**
- Modify: `README.md`, `CLAUDE.md` (fill in the real commands and ports)

- [ ] **Step 1:** From a clean start, run `docker compose -f deployment/docker-compose.yml down` (no `-v`), then `up -d`, then `cd backend && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`. Expected: all pass.
- [ ] **Step 2:** `curl -s localhost:8080/health` returns `{"status":"ok"}`. `curl -s localhost:8080/ready` returns `{"status":"ready"}`. Then `docker stop` Redis: `/ready` returns 503 with `redis`. Start Redis again.
- [ ] **Step 3:** `git grep -nE '(password|secret|api_key)\s*=\s*\S'` returns no real values. Confirm `.env` isn't tracked: `git ls-files .env` returns nothing.
- [ ] **Step 4:** In `project.md` §13, tick the boxes: backend starts, migrations, Redis, auth and roles, frontend loads, audit log.
- [ ] **Step 5:** Commit: `docs: phase 1 run instructions`.
