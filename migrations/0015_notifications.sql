-- Outgoing notifications: channels edited in the ARES UI, and the queue that is also their history.
CREATE TABLE notification_channels (
    id              uuid PRIMARY KEY,
    name            text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    kind            text NOT NULL CHECK (kind IN ('telegram')),
    -- What is not secret, per kind. Telegram: {"chat_id"}.
    config          jsonb NOT NULL,
    -- AES-256-GCM with ENCRYPTION_KEY: 12-byte nonce || ciphertext+tag; 'notify:' || id is the AAD.
    secret_enc      bytea NOT NULL,
    secret_last4    text NULL,
    enabled         boolean NOT NULL,
    events          text[] NOT NULL CHECK (
        events <@ ARRAY['approval_waiting', 'incident_opened', 'playbook_failed', 'verification_failed']),
    -- Also send the IP address and incident title.
    include_details boolean NOT NULL DEFAULT false,
    lang            text NOT NULL CHECK (lang IN ('en', 'id')),
    max_per_hour    integer NOT NULL CHECK (max_per_hour BETWEEN 1 AND 100),
    -- Result of the last message or test; cleared when the settings change.
    last_status     text NULL CHECK (last_status IN ('ok', 'error')),
    last_checked_at timestamptz NULL,
    last_error      text NULL,
    updated_by      uuid NOT NULL REFERENCES users(id),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX notification_channels_name_idx ON notification_channels (lower(name));

-- Written with the event it reports, so none is lost and none is sent for something undone.
CREATE TABLE notifications (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id  uuid NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    -- One of the channel's events, or 'held_back': how many messages the hourly limit kept.
    event       text NOT NULL,
    -- The response action, incident or playbook run it is about.
    subject_id  uuid NOT NULL,
    incident_id uuid NULL REFERENCES incidents(id),
    held        integer NULL,
    status      text NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued', 'sending', 'sent', 'failed', 'dropped', 'held')),
    attempts    integer NOT NULL DEFAULT 0,
    next_at     timestamptz NOT NULL DEFAULT now(),
    error       text NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    sent_at     timestamptz NULL,
    UNIQUE (channel_id, event, subject_id)
);
CREATE INDEX notifications_due_idx ON notifications (next_at) WHERE status IN ('queued', 'sending', 'held');
CREATE INDEX notifications_sent_idx ON notifications (channel_id, sent_at);
CREATE INDEX notifications_recent_idx ON notifications (created_at DESC);

GRANT SELECT, INSERT, UPDATE, DELETE ON notification_channels, notifications TO ares_app;
