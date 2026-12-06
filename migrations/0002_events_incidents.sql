-- Generic append-only guard for tables whose rows are a permanent record.
CREATE FUNCTION append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

CREATE TABLE events (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source          text NOT NULL,
    source_event_id text NOT NULL,
    occurred_at     timestamptz NOT NULL,
    received_at     timestamptz NOT NULL DEFAULT now(),
    severity        text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    category        text NOT NULL,
    title           text NOT NULL,
    host            text NULL,
    src_ip          inet NULL,
    dst_ip          inet NULL,
    username        text NULL,
    raw             jsonb NOT NULL DEFAULT '{}',
    UNIQUE (source, source_event_id)
);
CREATE INDEX events_received_idx ON events (received_at DESC, id DESC);

CREATE TABLE incidents (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    number      bigserial UNIQUE NOT NULL,
    title       text NOT NULL,
    description text NOT NULL DEFAULT '',
    severity    text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status      text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
    confidence  smallint NULL CHECK (confidence BETWEEN 0 AND 100),
    assignee_id uuid NULL REFERENCES users(id),
    created_by  uuid NOT NULL REFERENCES users(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    resolved_at timestamptz NULL
);
CREATE INDEX incidents_created_idx ON incidents (created_at DESC, id DESC);
CREATE INDEX incidents_status_idx ON incidents (status);

CREATE TABLE incident_events (
    incident_id uuid NOT NULL REFERENCES incidents(id),
    event_id    uuid NOT NULL REFERENCES events(id),
    linked_by   uuid NOT NULL REFERENCES users(id),
    linked_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE incident_timeline (
    id             bigserial PRIMARY KEY,
    incident_id    uuid NOT NULL REFERENCES incidents(id),
    at             timestamptz NOT NULL DEFAULT now(),
    actor_user_id  uuid NULL REFERENCES users(id),
    actor_username text NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('created', 'status_changed', 'severity_changed',
                       'confidence_changed', 'assigned', 'title_changed', 'comment', 'event_linked')),
    body           text NOT NULL DEFAULT '',
    data           jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX incident_timeline_incident_idx ON incident_timeline (incident_id, id);

CREATE TRIGGER events_append_only BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON events
    FOR EACH STATEMENT EXECUTE FUNCTION append_only();
CREATE TRIGGER incident_timeline_append_only BEFORE UPDATE OR DELETE ON incident_timeline
    FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER incident_timeline_no_truncate BEFORE TRUNCATE ON incident_timeline
    FOR EACH STATEMENT EXECUTE FUNCTION append_only();

GRANT SELECT, INSERT ON events, incident_events, incident_timeline TO ares_app;
GRANT SELECT, INSERT, UPDATE ON incidents TO ares_app;
GRANT USAGE ON SEQUENCE incidents_number_seq, incident_timeline_id_seq TO ares_app;
