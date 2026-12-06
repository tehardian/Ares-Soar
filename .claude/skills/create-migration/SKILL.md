---
name: create-migration
description: Create a reversible SQLx PostgreSQL migration for ARES, respecting append-only audit and evidence tables.
disable-model-invocation: true
argument-hint: <snake_case_name> [what it changes]
---

Create a migration for `$ARGUMENTS`.

## Steps
1. Read the existing files in `migrations/` to learn the current schema and naming style. Never edit a migration that has already been applied; add a new one instead.
2. Create the files:
   - With sqlx-cli installed: `sqlx migrate add -r <name> --source migrations`, which creates `.up.sql` and `.down.sql`.
   - Without it: create `migrations/<YYYYMMDDHHMMSS>_<name>.up.sql` and `.down.sql` by hand, using the same timestamp format as the existing files.
3. Write the up migration and a down migration that truly reverses it. If a reversal would lose data (a dropped column, a narrowed type), say so in a comment in the down file and tell the user.

## Rules
- **Append-only tables:** audit logs, chain-of-custody events, evidence records and response-action history. Never add UPDATE or DELETE paths to them, never drop or rewrite their columns destructively, and keep any triggers or permissions that enforce append-only.
- **Foreign keys and indexes:** add a foreign key for every reference to incidents, events or evidence, and index the columns queries will filter on (status, severity, timestamps, source alert ID).
- **Timestamps:** use `timestamptz`, never `timestamp`.
- **Deduplication:** source alert IDs from integrations get a unique constraint per source.
- **Secrets:** never store integration secrets in plain text.
- **Large tables:** avoid long table locks on tables that may grow (events, audit). Note it when a change would rewrite the table.

## Verify
If a dev database is reachable (`DATABASE_URL` is set), run `sqlx migrate run --source migrations`, then `sqlx migrate revert --source migrations`, then `run` again, so both directions are tested. Never run this against anything but the local dev database. If you can't verify, say so; don't claim it works.
