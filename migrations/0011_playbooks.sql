-- Playbooks that admins build from fixed step types, and their runs on incidents.
CREATE TABLE playbooks (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 500),
    steps       jsonb NOT NULL CHECK (jsonb_typeof(steps) = 'array'),
    enabled     boolean NOT NULL DEFAULT true,
    archived    boolean NOT NULL DEFAULT false,
    updated_by  uuid NOT NULL REFERENCES users(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX playbooks_name ON playbooks (lower(name)) WHERE NOT archived;

CREATE TABLE playbook_runs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    playbook_id   uuid NOT NULL REFERENCES playbooks(id),
    playbook_name text NOT NULL,
    incident_id   uuid NOT NULL REFERENCES incidents(id),
    target        inet NULL,
    -- Language of text the AI writes for the approver.
    lang          text NOT NULL CHECK (lang IN ('en', 'id')),
    -- queued: the next step may be taken. running: a step is in progress.
    status        text NOT NULL DEFAULT 'queued' CHECK (status IN (
                      'queued', 'running', 'waiting_approval', 'completed', 'stopped', 'failed', 'cancelled')),
    -- The step to take next, or the one in progress.
    position      integer NOT NULL DEFAULT 0,
    -- Steps act with this user's rights and are recorded under this name and address.
    started_by    uuid NOT NULL REFERENCES users(id),
    started_ip    inet NOT NULL,
    started_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    ended_at      timestamptz NULL
);
CREATE UNIQUE INDEX playbook_runs_one_unfinished ON playbook_runs (playbook_id, incident_id)
    WHERE status IN ('queued', 'running', 'waiting_approval');
CREATE INDEX playbook_runs_incident_idx ON playbook_runs (incident_id, started_at);
CREATE INDEX playbook_runs_open_idx ON playbook_runs (updated_at)
    WHERE status IN ('queued', 'running', 'waiting_approval');

-- Each run keeps its own copy of the steps, so editing the playbook changes nothing here.
CREATE TABLE playbook_run_steps (
    run_id      uuid NOT NULL REFERENCES playbook_runs(id),
    position    integer NOT NULL,
    step        jsonb NOT NULL,
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN (
                    'pending', 'running', 'waiting', 'done', 'stopped', 'failed', 'interrupted', 'cancelled')),
    attempts    integer NOT NULL DEFAULT 0,
    result      jsonb NOT NULL DEFAULT '{}',
    error       text NULL,
    action_id   uuid NULL REFERENCES response_actions(id),
    started_at  timestamptz NULL,
    finished_at timestamptz NULL,
    PRIMARY KEY (run_id, position)
);

GRANT SELECT, INSERT, UPDATE ON playbooks, playbook_runs, playbook_run_steps TO ares_app;

ALTER TABLE incident_timeline DROP CONSTRAINT incident_timeline_kind_check;
ALTER TABLE incident_timeline ADD CONSTRAINT incident_timeline_kind_check CHECK (kind IN (
    'created', 'status_changed', 'severity_changed', 'confidence_changed', 'assigned',
    'title_changed', 'comment', 'event_linked', 'enriched', 'response', 'evidence', 'ai_summary',
    'disposition_changed', 'connector', 'playbook'));
