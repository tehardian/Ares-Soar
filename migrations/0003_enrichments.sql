-- Threat-intel lookups: one row per (IP, provider) call. Append-only history; the API reads the newest.
CREATE TABLE enrichments (
    id           bigserial PRIMARY KEY,
    indicator    inet NOT NULL,
    provider     text NOT NULL CHECK (provider IN ('virustotal', 'otx', 'abuseipdb')),
    looked_up_at timestamptz NOT NULL DEFAULT now(),
    status       text NOT NULL CHECK (status IN ('ok', 'error', 'rate_limited')),
    verdict      text NULL CHECK (verdict IN ('malicious', 'suspicious', 'harmless', 'unknown')),
    score        smallint NULL CHECK (score BETWEEN 0 AND 100),
    summary      jsonb NOT NULL DEFAULT '{}',
    error        text NULL
);
CREATE INDEX enrichments_lookup_idx ON enrichments (indicator, provider, looked_up_at DESC);

CREATE TRIGGER enrichments_append_only BEFORE UPDATE OR DELETE ON enrichments
    FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER enrichments_no_truncate BEFORE TRUNCATE ON enrichments
    FOR EACH STATEMENT EXECUTE FUNCTION append_only();

GRANT SELECT, INSERT ON enrichments TO ares_app;
GRANT USAGE ON SEQUENCE enrichments_id_seq TO ares_app;

ALTER TABLE incident_timeline DROP CONSTRAINT incident_timeline_kind_check;
ALTER TABLE incident_timeline ADD CONSTRAINT incident_timeline_kind_check CHECK (kind IN (
    'created', 'status_changed', 'severity_changed', 'confidence_changed', 'assigned',
    'title_changed', 'comment', 'event_linked', 'enriched'));
