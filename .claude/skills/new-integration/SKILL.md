---
name: new-integration
description: Scaffold a new ARES integration adapter (Wazuh, Shuffle, TheHive, Cortex, a threat-intel provider) with config, health, validation, fixtures and tests.
disable-model-invocation: true
argument-hint: <integration-name> [short description]
---

Scaffold the integration `$ARGUMENTS` in the ARES backend.

## First
1. Read `backend/src/integrations/` and copy the structure of the newest existing adapter. Match it rather than inventing a new pattern. If none exist yet, this is the first one: keep it minimal, because it becomes the template.
2. Look up the integration's official API docs (use context7 or the vendor docs) for the auth method, the endpoints you need, rate limits and the payload shapes. Don't guess field names.

## Each adapter must have
- **Location:** `backend/src/integrations/<name>/`, registered wherever the other adapters are registered.
- **Config:** read from env vars named `<NAME>_BASE_URL`, `<NAME>_API_KEY` and so on. Add them to `.env.example` with empty values. Never touch `.env`.
- **`not_configured` status:** missing config sets the adapter to `not_configured`. It must never fail startup or panic.
- **Health check:** report the connection state, the time of the last successful sync and the last error (auth failure, rate limit, unreachable), so the Integration Health view can show it.
- **Validation at the boundary:** parse every inbound payload into typed structs with Serde. Reject malformed input with a clear error, never pass raw JSON through, and record the source metadata.
- **Normalization:** map inbound events to the ARES internal event model, keeping the source alert ID for deduplication and linking to incidents.
- **Timeouts and limits:** set an HTTP client timeout, a request size limit, and backoff on rate-limit responses.
- **Secret hygiene:** keep credentials out of logs, errors and `Debug` output; redact them.
- **State-changing calls:** if the adapter can act on anything (block, isolate, run a workflow), route the call through the policy and approval layer, never call it directly. Then run the response-policy-reviewer agent.

## Tests
- Fixtures in `tests/fixtures/<name>/`: one valid payload, one malformed payload and one duplicate. Use real sample payloads from the vendor docs, with any secrets or real IPs scrubbed.
- Tests: normalizing a valid payload, rejecting a malformed one, skipping a duplicate, and reporting `not_configured` when the env vars are missing.
- Finish with `cargo fmt --check && cargo check && cargo test`, and report the actual result.
