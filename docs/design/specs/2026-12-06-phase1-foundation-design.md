# ARES SOAR: Phase 1 Foundation Design

Date: 2026-12-06. Status: approved by the owner (approach and session auth). Full context: `project.md`.

## Intent
ARES is an independent portfolio SOAR. It must run locally, do real work and survive scrutiny. Phase 1 builds the foundation every later phase stands on: a running Rust API with real login, roles and an audit trail, backed by Postgres and Redis, and a SOC frontend shell that talks to it. There are no security features (ingestion, incidents) yet.

## Goals
- `cargo run` starts the backend and validates its configuration at startup. A bad required setting gives a clear error and exits.
- Postgres migrations run on startup. Redis is connected.
- Login and logout work, with server-side sessions, and roles `admin`, `analyst` and `read_only` are enforced on the server.
- Every authentication event and admin action is written to an append-only audit log.
- The frontend loads, logs in, shows the navigation shell, an empty-state Overview and a working Audit Logs page.

## Non-goals (Phase 1)
- Wazuh or any other integration. Their settings exist and report `not_configured`.
- Incidents, events, playbooks, response actions.
- Containerizing the backend and frontend. Compose runs only Postgres and Redis.
- Password reset, MFA, SSO, user self-registration.

## Anti-goals (a failure even if it works)
- Default or hardcoded credentials anywhere.
- Fabricated metrics or demo data in the UI.
- Authorization that lives only in the frontend.
- An audit log the application can UPDATE or DELETE.
- Secrets in Git or in logs.

## Constraints
- Environment: WSL2 Ubuntu-24.04, project at `D:\ares` (WSL path `/mnt/d/ares`; owner request 2026-12-06), built with the WSL toolchain. Use the distro's native Docker Engine (docker.io 29), not Docker Desktop.
- Ports: another project holds 5432, 3000 and 4000. ARES uses Postgres on 127.0.0.1:15432, Redis on 127.0.0.1:16379, the backend on 8080 and Vite on 5173.
- Machine: 7.4 GB RAM in WSL, 12 cores.

## Approaches considered
**Where it runs:** (A) WSL Ubuntu, (B) Windows `D:\ares`, (C) everything in containers. **Chosen: A.** It matches the plan, gives a Linux toolchain like production, and fast file I/O. B needs MSVC build tools and has slow Docker mounts. C has a slow edit loop.

**Session mechanism:** (A) server-side sessions in Redis behind an httpOnly cookie, (B) JWT. **Chosen: A.** Sessions can be revoked immediately, which a SOC needs, and there's no token block-list to build. `JWT_SECRET` is dropped from `.env.example`.

## Design

### Repository
```
ares-soar/
  backend/      Rust crate (single crate in Phase 1; split later if needed)
  frontend/     React + TypeScript + Vite
  migrations/   SQLx migrations (repo root, per project.md)
  deployment/docker-compose.yml   postgres:16 + redis:7
  docs/
  .env.example  .gitignore  README.md  CLAUDE.md  project.md
```

### Backend
- **Stack:** Axum, Tokio, SQLx (Postgres, rustls, runtime migrations via `sqlx::migrate!`), the `redis` crate (tokio connection manager), `tracing` + `tracing-subscriber` with JSON output, `thiserror` for errors, `argon2` for password hashing, `tower-http` for timeouts, body limits and CORS.
- **Config:** env vars, loaded from `.env` by `dotenvy` in development. Required: `DATABASE_URL`, `REDIS_URL`, `APP_HOST`, `APP_PORT`, `FRONTEND_ORIGIN`. Optional integration groups (Wazuh, Shuffle, TheHive, Cortex, VT, OTX, AbuseIPDB) report `not_configured` when unset. Secrets are wrapped in a type that never prints its value in `Debug` or logs.
- **Errors:** one `AppError` enum mapped to JSON `{ "error": code, "message": ... }` with the matching status code. Internal errors are logged with detail and returned to the client as a generic message.
- **Endpoints:**
  - `GET /health`: process liveness.
  - `GET /ready`: Postgres `SELECT 1` plus Redis `PING`. Returns 503 with the failing dependency named.
  - `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`.
  - `GET /api/users` (admin), `POST /api/users` (admin), `PATCH /api/users/{id}` for role and active flag (admin; an admin can't demote or deactivate themselves).
  - `GET /api/audit` (admin, analyst): paginated, newest first.
  - `GET /api/integrations`: configured / not_configured per integration (any logged-in role).
- **Sessions:**
  - The session ID is 32 random bytes, base64url-encoded. The Redis key `session:<sha256(id)>` holds the user ID and role, with an 8-hour idle TTL refreshed on use.
  - The cookie is `ares_session`: HttpOnly, SameSite=Strict, Path=/, and Secure when `APP_ENV != development`.
  - Logout deletes the key. Deactivating a user or changing their role deletes all of that user's sessions, tracked through a Redis set `user_sessions:<uid>`.
  - CSRF: SameSite=Strict, plus every state-changing request must carry `Content-Type: application/json` (which blocks simple cross-site form posts).
- **Login hardening:**
  - Argon2id password hashes.
  - The same generic error for an unknown user and a wrong password, with a dummy hash verification so response timing doesn't reveal which.
  - A Redis rate limit: 5 failed attempts per username plus IP per 15 minutes, then 429.
  - Request body limit 64 KB, request timeout 15 s.
- **Roles:** an Axum extractor `AuthUser` loads the session, and helper guards `require_role(&[Role::Admin])` check it inside handlers. Read-only users get no mutating endpoint.
- **Audit:**
  - Table `audit_log`: id, at (`timestamptz`), actor_user_id (nullable), actor_username, action, target_type, target_id, outcome, source_ip, details (`jsonb`).
  - Append-only is enforced in the database: a trigger raises on UPDATE and DELETE.
  - Events recorded: login success and failure, logout, user created, role changed, user activated or deactivated, and audit log viewed.
- **First admin:** the subcommand `ares-backend create-admin --username <u>` reads the password from stdin (prompted when interactive) and refuses to run if an admin already exists unless `--force` is given. It is audited with actor `system`.

### Database (migration 0001)
- `users`: id uuid PK, username citext unique, password_hash, role (`admin|analyst|read_only` check), is_active, created_at, updated_at.
- `audit_log`: as above, with an index on `at desc`, plus the append-only trigger.
- Sessions live in Redis only.

### Frontend
- React 18 + TypeScript + Vite + React Router. Styling is plain CSS with custom properties for the palette: navy `#0b1220` base, panels `#111a2e`, electric blue `#3b82f6`, cyan `#22d3ee`, red, amber and green status colours. Font: Inter.
- Vite proxies `/api`, `/health` and `/ready` to `:8080`, so the cookie is same-origin in development.
- **Pages:**
  - Login.
  - The app shell: sidebar with all six nav groups from `project.md`, a top bar with user, role, logout and readiness dot.
  - Overview: empty states only, plus the live readiness and integration status from the API.
  - Audit Logs: a dense table with pagination.
  - Users: an admin-only list.
  - Every other route: a "Planned for Phase N" placeholder.
- The UI hides admin-only navigation for non-admins as a convenience only; the server is the enforcement.

### Testing
- **Unit:** config validation, role checks, the session ID hashing, error mapping.
- **Integration:** run against the Compose Postgres and Redis.
  - login succeeds or fails and is audited
  - the rate limit triggers
  - read_only gets 403 on admin endpoints
  - `UPDATE audit_log` raises an error
  - `/ready` returns 503 when Redis is down
- **Frontend:** `tsc --noEmit` and the build pass. A manual smoke test: log in, view the audit log, log out.
- `cargo fmt --check`, `cargo clippy -- -D warnings` and `cargo test` must pass.

### Phase 1 acceptance
These map to the `project.md` MVP items: backend starts; migrations work; Redis works; authentication and role checks work; the frontend loads; the audit log records analyst and admin actions.

## Decisions from the builder check (author's calls, owner to review)
1. **Two database roles.**
   - `ares_owner` owns the schema and runs migrations through `MIGRATION_DATABASE_URL`.
   - The app serves requests as `ares_app` through `DATABASE_URL`. On `audit_log` it has SELECT and INSERT only, with UPDATE, DELETE and TRUNCATE revoked. It has normal DML on the other tables and no DDL.
   - The startup migration step connects with the owner URL, so the app never holds owner rights while serving.
   - A Compose init script creates both roles, using passwords from `.env`.
   - Integration tests run against a separate `ares_test` database that the owner can drop and recreate. Tests never delete audit rows.
2. **Client IP.**
   - The peer socket address is used by default.
   - `X-Forwarded-For` is honoured only when the peer is listed in `TRUSTED_PROXIES` (comma-separated IPs, empty by default). `.env.example` sets `127.0.0.1` for the Vite proxy in development.
   - The rightmost untrusted address is used.
3. **Brute-force limits.**
   - 5 failures per username+IP per 15 minutes, plus 30 failures per IP per 15 minutes.
   - Every block is audited as `login_blocked`.
   - A successful login clears only the username+IP counter.
4. **`APP_ENV` is required** (`development`, `production` or `test`). Startup fails without it. Only `development` and `test` drop the cookie's `Secure` flag.
5. **Session lifetime.** There's an absolute cap of 12 hours on top of the 8-hour idle TTL. The session record stores `created_at`, and the extractor rejects sessions older than the cap.
6. **Passwords.**
   - Admins set the initial password in `POST /api/users`, minimum 12 characters and maximum 128.
   - Users change their own password at `POST /api/auth/password`, which needs the current password and revokes the user's other sessions.
   - Admins reset a password at `POST /api/users/{id}/password`, which revokes all of that user's sessions.
   - All of these are audited, and passwords never appear in the audit details.
7. **`create-admin --force`** only creates an additional admin. It never changes an existing account. It is audited with actor `system`.

## Left to the builder
Crate versions (latest stable), module layout inside `backend/src`, pagination style, exact component structure in the frontend.
