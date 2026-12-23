-- Evidence registry: the bytes, their SHA-256 at collection, and who collected them. Immutable.
-- shortcut: content lives in Postgres (10 MiB cap per item), move to object storage if evidence grows.
CREATE TABLE evidence (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id  uuid NOT NULL REFERENCES incidents(id),
    filename     text NOT NULL CHECK (length(filename) BETWEEN 1 AND 255),
    media_type   text NOT NULL,
    size_bytes   bigint NOT NULL CHECK (size_bytes >= 0),
    sha256       text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    content      bytea NOT NULL,
    source       text NOT NULL DEFAULT '',
    collected_by uuid NOT NULL REFERENCES users(id),
    collected_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX evidence_incident_idx ON evidence (incident_id, collected_at);

-- Chain of custody: every collection, verification and download, in order.
CREATE TABLE evidence_custody (
    id             bigserial PRIMARY KEY,
    evidence_id    uuid NOT NULL REFERENCES evidence(id),
    at             timestamptz NOT NULL DEFAULT now(),
    actor_user_id  uuid NOT NULL REFERENCES users(id),
    actor_username text NOT NULL,
    action         text NOT NULL CHECK (action IN ('collected', 'verified', 'verification_failed', 'downloaded')),
    sha256         text NOT NULL,
    note           text NOT NULL DEFAULT ''
);
CREATE INDEX evidence_custody_evidence_idx ON evidence_custody (evidence_id, id);

CREATE TRIGGER evidence_append_only BEFORE UPDATE OR DELETE ON evidence
    FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER evidence_no_truncate BEFORE TRUNCATE ON evidence
    FOR EACH STATEMENT EXECUTE FUNCTION append_only();
CREATE TRIGGER evidence_custody_append_only BEFORE UPDATE OR DELETE ON evidence_custody
    FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER evidence_custody_no_truncate BEFORE TRUNCATE ON evidence_custody
    FOR EACH STATEMENT EXECUTE FUNCTION append_only();

GRANT SELECT, INSERT ON evidence, evidence_custody TO ares_app;
GRANT USAGE ON SEQUENCE evidence_custody_id_seq TO ares_app;

ALTER TABLE incident_timeline DROP CONSTRAINT incident_timeline_kind_check;
ALTER TABLE incident_timeline ADD CONSTRAINT incident_timeline_kind_check CHECK (kind IN (
    'created', 'status_changed', 'severity_changed', 'confidence_changed', 'assigned',
    'title_changed', 'comment', 'event_linked', 'enriched', 'response', 'evidence', 'ai_summary'));
