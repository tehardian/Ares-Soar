-- Slack: the webhook URL is the secret, config is {}. Jira: {"site", "email", "project", "issue_type"}.
ALTER TABLE notification_channels DROP CONSTRAINT notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check
    CHECK (kind IN ('telegram', 'slack', 'jira'));

-- 'unknown': Jira did not answer, so the issue may exist. Not repeated: a duplicate is worse.
ALTER TABLE notifications DROP CONSTRAINT notifications_status_check;
ALTER TABLE notifications ADD CONSTRAINT notifications_status_check CHECK (status IN (
    'queued', 'sending', 'sent', 'failed', 'dropped', 'held', 'unknown'));

-- One Jira issue per incident and channel; later events become its comments.
CREATE TABLE notification_issues (
    channel_id  uuid NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    incident_id uuid NOT NULL REFERENCES incidents(id),
    issue_key   text NOT NULL,
    PRIMARY KEY (channel_id, incident_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_issues TO ares_app;
