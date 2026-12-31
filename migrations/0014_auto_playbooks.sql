-- One playbook that ARES starts by itself on the incidents it opens. None until an admin picks one.
ALTER TABLE auto_incident_settings
    ADD COLUMN playbook_id      uuid NULL REFERENCES playbooks(id),
    -- The admin who chose it; shown to whoever approves a block it asks for.
    ADD COLUMN playbook_by      uuid NULL REFERENCES users(id),
    ADD COLUMN max_runs_per_day integer NOT NULL DEFAULT 30 CHECK (max_runs_per_day BETWEEN 1 AND 200),
    -- Language of text the AI writes for the approver.
    ADD COLUMN lang             text NOT NULL DEFAULT 'en' CHECK (lang IN ('en', 'id')),
    ADD CONSTRAINT playbook_has_chooser CHECK (playbook_id IS NULL OR playbook_by IS NOT NULL);

-- Written with the incident, so a restart loses nothing. At most one per incident, ever.
CREATE TABLE auto_playbook_plans (
    incident_id uuid PRIMARY KEY REFERENCES incidents(id),
    -- The alert that opened the incident: its source address is the target of a "chosen" block.
    event_id    uuid NOT NULL REFERENCES events(id),
    playbook_id uuid NOT NULL REFERENCES playbooks(id),
    chosen_by   uuid NOT NULL REFERENCES users(id),
    lang        text NOT NULL,
    due_at      timestamptz NOT NULL DEFAULT now() + interval '1 minute',
    outcome     text NOT NULL DEFAULT 'planned' CHECK (outcome IN ('planned', 'started', 'skipped', 'limited')),
    decided_at  timestamptz NULL
);
CREATE INDEX auto_playbook_plans_due_idx ON auto_playbook_plans (due_at) WHERE outcome = 'planned';
CREATE INDEX auto_playbook_plans_decided_idx ON auto_playbook_plans (decided_at);
GRANT SELECT, INSERT, UPDATE ON auto_playbook_plans TO ares_app;

-- started_by NULL: ARES started it, with the playbook chosen_by this admin.
ALTER TABLE playbook_runs
    ALTER COLUMN started_by DROP NOT NULL,
    ALTER COLUMN started_ip DROP NOT NULL,
    ADD COLUMN chosen_by uuid NULL REFERENCES users(id),
    ADD CONSTRAINT automatic_or_personal CHECK (
        (started_by IS NULL) = (chosen_by IS NOT NULL) AND (started_by IS NULL) = (started_ip IS NULL));
CREATE UNIQUE INDEX playbook_runs_one_automatic ON playbook_runs (incident_id) WHERE started_by IS NULL;

-- requested_by NULL: ARES asked, during an automatic run. Nothing else may leave it empty.
ALTER TABLE response_actions
    ALTER COLUMN requested_by DROP NOT NULL,
    ADD CONSTRAINT requester_known CHECK (requested_by IS NOT NULL OR playbook_run_id IS NOT NULL);
