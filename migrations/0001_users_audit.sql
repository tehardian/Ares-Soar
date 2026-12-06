CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username      citext UNIQUE NOT NULL,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin', 'analyst', 'read_only')),
    is_active     boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id             bigserial PRIMARY KEY,
    at             timestamptz NOT NULL DEFAULT now(),
    actor_user_id  uuid NULL REFERENCES users(id),
    actor_username text NOT NULL,
    action         text NOT NULL,
    target_type    text NULL,
    target_id      text NULL,
    outcome        text NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    source_ip      inet NULL,
    details        jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at_idx ON audit_log (at DESC);

-- Append-only: blocks UPDATE/DELETE/TRUNCATE even for the owner role.
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;
CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- Runtime role: no DDL, no audit rewrites, no user deletion (deactivate instead).
GRANT SELECT, INSERT ON audit_log TO ares_app;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO ares_app;
GRANT SELECT, INSERT, UPDATE ON users TO ares_app;
