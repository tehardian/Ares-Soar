# Integration Settings (CTI keys inside ARES): Design

Date: 2026-12-18. Approved by the owner ("menurut usulan anda"). The model is ARTEX's LLM profile page.

## Intent
Admins configure the threat-intel providers (VirusTotal, OTX, AbuseIPDB) from the ARES UI instead of editing `.env` and restarting. Each provider is a card showing its real health, where its key comes from, and Edit, Test and On/Off controls.

## Approaches considered
1. **Keys in the database, encrypted with `ENCRYPTION_KEY`, with `.env` as fallback (chosen).** Existing setups keep working, and the key is unreadable without the env secret.
2. Plaintext keys in the database: rejected, because a database dump would leak every key.
3. ARES writing to `.env` itself: rejected, because it needs a restart, races with editors, and the repo hook guards `.env`.

## Decisions
- **Table `integration_settings`:** one row per provider with `enabled`, `api_key_enc` (AES-256-GCM; random 96-bit nonce prepended; the provider name is the AAD), `key_last4`, `base_url`, `updated_by` and `updated_at`.
- **`ENCRYPTION_KEY`:** base64 of 32 bytes. If it is malformed, startup fails. If it is missing, ARES still runs but refuses to store keys (503), and keys can only come from `.env`.
- **Precedence:** a stored key overrides the `.env` key, and a stored base URL overrides `*_BASE_URL`. Clearing the stored key falls back to `.env`. A disabled provider reports `disabled` and is never called.
- **Secrets stay hidden:** a key never leaves the server. The API shows `key_last4` only for keys of 12 or more characters. Audit rows record what changed (`key_changed`, `enabled`, `base_url`), never the value. A stored key that cannot be decrypted (because `ENCRYPTION_KEY` changed) counts as missing and is flagged on the card.
- **Health:** the newest enrichment row per provider (ok, error or rate_limited, with its time and error). No made-up numbers.
- **Test connection:** one uncached lookup of 8.8.8.8 with the effective settings. The result is recorded like any other lookup, so health updates.
- **Access:** the endpoints are admin-only: `GET /api/settings/intel`, `PUT /api/settings/intel/{name}` and `POST /api/settings/intel/{name}/test`.
- **Base URL:** must be http(s), at most 200 characters, with no query or fragment.

## Not in scope
The Wazuh webhook token stays in `.env`. Multiple profiles per provider are not supported. Shuffle, TheHive and Cortex cards come later with their integrations.
