-- Targets a response action may touch. Anything outside these ranges is denied.
CREATE TABLE response_allowlist (
    id         bigserial PRIMARY KEY,
    target     cidr NOT NULL UNIQUE,
    note       text NOT NULL DEFAULT '',
    created_by uuid NOT NULL REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE response_actions (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id    uuid NOT NULL REFERENCES incidents(id),
    playbook       text NOT NULL,
    action         text NOT NULL CHECK (action IN ('block_ip')),
    target         inet NOT NULL,
    mode           text NOT NULL CHECK (mode IN ('dry_run')),
    status         text NOT NULL CHECK (status IN ('pending_approval', 'rejected', 'verified',
                       'verification_failed', 'rolled_back')),
    policy         jsonb NOT NULL,
    requested_by   uuid NOT NULL REFERENCES users(id),
    requested_at   timestamptz NOT NULL DEFAULT now(),
    decided_by     uuid NULL REFERENCES users(id),
    decided_at     timestamptz NULL,
    decision_note  text NOT NULL DEFAULT '',
    executed_at    timestamptz NULL,
    result         jsonb NOT NULL DEFAULT '{}',
    verification   jsonb NOT NULL DEFAULT '{}',
    rolled_back_by uuid NULL REFERENCES users(id),
    rolled_back_at timestamptz NULL
);
-- Idempotency: one pending or in-effect action per (action, target).
CREATE UNIQUE INDEX response_actions_one_active ON response_actions (action, target)
    WHERE status IN ('pending_approval', 'verified');
CREATE INDEX response_actions_incident_idx ON response_actions (incident_id, requested_at);

-- Dry-run state: what the simulated firewall would be blocking now. Verification reads it.
CREATE TABLE simulated_blocklist (
    target    inet PRIMARY KEY,
    action_id uuid NOT NULL REFERENCES response_actions(id),
    added_at  timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, DELETE ON response_allowlist, simulated_blocklist TO ares_app;
GRANT SELECT, INSERT, UPDATE ON response_actions TO ares_app;
-- Approval reads the allowlist FOR SHARE (so a concurrent delete waits), which needs an UPDATE grant.
GRANT UPDATE (note) ON response_allowlist TO ares_app;
GRANT USAGE ON SEQUENCE response_allowlist_id_seq TO ares_app;

ALTER TABLE incident_timeline DROP CONSTRAINT incident_timeline_kind_check;
ALTER TABLE incident_timeline ADD CONSTRAINT incident_timeline_kind_check CHECK (kind IN (
    'created', 'status_changed', 'severity_changed', 'confidence_changed', 'assigned',
    'title_changed', 'comment', 'event_linked', 'enriched', 'response'));
