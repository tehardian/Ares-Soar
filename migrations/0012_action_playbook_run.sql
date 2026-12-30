-- Ties a block request to the playbook run that made it, in the same transaction as the request, so
-- a retry after a crash finds it instead of asking for a second block.
ALTER TABLE response_actions ADD COLUMN playbook_run_id uuid NULL REFERENCES playbook_runs(id);
CREATE UNIQUE INDEX response_actions_one_per_run ON response_actions (playbook_run_id)
    WHERE playbook_run_id IS NOT NULL AND status <> 'verification_failed';
