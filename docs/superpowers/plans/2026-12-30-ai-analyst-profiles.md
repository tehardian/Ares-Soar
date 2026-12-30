# AI Analyst Profiles Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Admins manage the AI analyst's model profiles in the UI; one active profile writes the summaries.

**Architecture:** `llm.rs` sends one prompt to one target (Anthropic SDK, or `/chat/completions` over reqwest). `llm_profiles.rs` owns the table, the admin API and `active()`. `summary.rs` asks `active()` for a target and records the result.

**Tech Stack:** Rust, Axum 0.8, SQLx 0.9, `anthropic` 0.5, reqwest 0.13, React 19, TypeScript.

**Spec:** docs/superpowers/specs/2026-12-30-ai-analyst-profiles-design.md

## Global Constraints
- Never return, log or audit a key. Tests never call a real provider.
- `SYSTEM` in `summary.rs` stays fixed. No failover to another provider.
- New SQL goes in `migrations/0008_llm_profiles.sql`; applied migrations are not edited.
- Run cargo in the `ares-rust-dev` container (README, "Without build-essential").

## Review Focus
- The active profile's key no longer decrypts while `.env` has a key: 503, and nothing is sent.
- The base URL changes but the key is not re-entered: 400, old settings kept.
- The provider answers with a redirect: error, and the second host receives nothing.
- The provider returns 200 with empty or refused content: the summary fails and no timeline entry is written.
- Two admins activate different profiles at once: exactly one is active.

### Task 1: Provider call and profile API

**Files:** Create `migrations/0008_llm_profiles.sql`, `backend/src/llm.rs`, `backend/src/llm_profiles.rs`, `backend/tests/llm.rs`. Modify `settings.rs` (share crypto helpers), `summary.rs`, `app.rs`, `audit_routes.rs`, `inventory.rs`, `lib.rs`.

**Interfaces (produces):**
- `llm::Target { profile_id, name, provider, model, base_url, effort, key, instructions, version }`
- `llm::ask(&Target, system: &str, prompt: String) -> Result<llm::Answer, llm::Failure>`; `Answer { text, model, truncated }`; `Failure(String)`
- `llm_profiles::active(&AppState) -> Result<Active, AppError>`; `Active::{Ready(Target), Broken { name, reason }, None}`
- `GET|POST /api/settings/llm`, `PUT|DELETE /api/settings/llm/{id}`, `PUT /api/settings/llm/active` with `{ "id": uuid | null }`, `POST /api/settings/llm/{id}/test`
- `GET /api/summaries` adds `profile`, `provider`, `destination`, `problem`, and `model` per item.

- [ ] Write `backend/tests/llm.rs` against a mock provider: access control, encryption, one active profile, both request formats, locked prompt plus extra instructions, health, audit, and each Review Focus line.
- [ ] Run `cargo test --test llm`; expect failures (routes missing).
- [ ] Implement, then run fmt, clippy and the full test suite; expect all to pass.
- [ ] Commit.

### Task 2: Profile cards on the AI Security Analyst page

**Files:** Create `frontend/src/pages/LlmSettings.tsx`. Modify `Investigation.tsx`, `Integrations.tsx`, `soc.ts`, `README.md`, `.env.example`.

- [ ] Build the cards (star, provider, health, model, destination, key …last4; Set active, Edit, Test, Delete, Add profile) for admins, and the destination line for every role.
- [ ] Run `tsc --noEmit` and `vite build`; expect exit code 0.
- [ ] Check the page in a browser at 1440 and 390 px: list, empty, add, edit, delete confirm.
- [ ] Commit.
