-- Analyst verdict on an incident; the false-positive rate is measured from it.
ALTER TABLE incidents ADD COLUMN disposition text NULL
    CHECK (disposition IN ('true_positive', 'false_positive', 'benign'));

-- A rollback whose verification failed is recorded, not just raised, so rollback success is measurable.
ALTER TABLE response_actions DROP CONSTRAINT response_actions_status_check;
ALTER TABLE response_actions ADD CONSTRAINT response_actions_status_check CHECK (status IN (
    'pending_approval', 'rejected', 'verified', 'verification_failed', 'rolled_back', 'rollback_failed'));
-- The block is still in effect after a failed rollback: keep it counted as active.
DROP INDEX response_actions_one_active;
CREATE UNIQUE INDEX response_actions_one_active ON response_actions (action, target)
    WHERE status IN ('pending_approval', 'verified', 'rollback_failed');

ALTER TABLE incident_timeline DROP CONSTRAINT incident_timeline_kind_check;
ALTER TABLE incident_timeline ADD CONSTRAINT incident_timeline_kind_check CHECK (kind IN (
    'created', 'status_changed', 'severity_changed', 'confidence_changed', 'assigned',
    'title_changed', 'comment', 'event_linked', 'enriched', 'response', 'evidence', 'ai_summary',
    'disposition_changed', 'connector'));
