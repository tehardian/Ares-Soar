-- Incidents that ARES makes by itself from Wazuh alerts. Off until an admin switches it on.
CREATE TABLE auto_incident_settings (
    only_row       boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    enabled        boolean NOT NULL DEFAULT false,
    min_severity   text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('low', 'medium', 'high', 'critical')),
    window_minutes integer NOT NULL DEFAULT 60 CHECK (window_minutes BETWEEN 5 AND 1440),
    max_per_hour   integer NOT NULL DEFAULT 20 CHECK (max_per_hour BETWEEN 1 AND 200),
    updated_by     uuid NULL REFERENCES users(id),
    updated_at     timestamptz NULL
);
INSERT INTO auto_incident_settings DEFAULT VALUES;

-- What became of each alert that arrived while the feature was on (events itself is append-only).
CREATE TABLE event_triage (
    event_id    uuid PRIMARY KEY REFERENCES events(id),
    n           bigint GENERATED ALWAYS AS IDENTITY,
    -- below: under the minimum severity. counted: belongs to the incident, which already has enough
    -- linked events. limited: hourly limit reached. off: switched off before it was sorted.
    outcome     text NOT NULL DEFAULT 'pending' CHECK (outcome IN (
                    'pending', 'below', 'created', 'joined', 'counted', 'limited', 'off')),
    incident_id uuid NULL REFERENCES incidents(id),
    sorted_at   timestamptz NULL
);
CREATE INDEX event_triage_pending_idx ON event_triage (n) WHERE outcome = 'pending';
CREATE INDEX event_triage_limited_idx ON event_triage (sorted_at) WHERE outcome = 'limited';
CREATE INDEX event_triage_counted_idx ON event_triage (incident_id) WHERE outcome = 'counted';
CREATE INDEX incident_events_event_idx ON incident_events (event_id);

-- NULL means ARES itself, not a person.
ALTER TABLE incidents ALTER COLUMN created_by DROP NOT NULL;
ALTER TABLE incident_events ALTER COLUMN linked_by DROP NOT NULL;

GRANT SELECT, UPDATE ON auto_incident_settings TO ares_app;
GRANT SELECT, INSERT, UPDATE ON event_triage TO ares_app;

ALTER TABLE incident_timeline DROP CONSTRAINT incident_timeline_kind_check;
ALTER TABLE incident_timeline ADD CONSTRAINT incident_timeline_kind_check CHECK (kind IN (
    'created', 'status_changed', 'severity_changed', 'confidence_changed', 'assigned',
    'title_changed', 'comment', 'event_linked', 'enriched', 'response', 'evidence', 'ai_summary',
    'disposition_changed', 'connector', 'playbook', 'events_linked'));
