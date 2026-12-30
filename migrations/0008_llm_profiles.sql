-- Language-model profiles for the AI analyst, edited in the ARES UI. With none active, .env applies.
CREATE TABLE llm_profiles (
    id              uuid PRIMARY KEY,
    name            text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    provider        text NOT NULL CHECK (provider IN ('anthropic', 'openai')),
    model           text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 200),
    -- NULL = the provider's own address.
    base_url        text NULL,
    -- NULL = the model's default.
    effort          text NULL CHECK (effort IN ('low', 'medium', 'high', 'xhigh', 'max')),
    -- Added after the built-in system prompt, never instead of it.
    instructions    text NULL CHECK (char_length(instructions) <= 2000),
    -- AES-256-GCM with ENCRYPTION_KEY: 12-byte nonce || ciphertext+tag; 'llm:' || id is the AAD.
    api_key_enc     bytea NULL,
    key_last4       text NULL,
    is_active       boolean NOT NULL DEFAULT false,
    -- Result of the last summary or test; cleared when the profile is edited.
    last_status     text NULL CHECK (last_status IN ('ok', 'error')),
    last_checked_at timestamptz NULL,
    last_error      text NULL,
    updated_by      uuid NOT NULL REFERENCES users(id),
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX llm_profiles_name_idx ON llm_profiles (lower(name));
CREATE UNIQUE INDEX llm_profiles_one_active_idx ON llm_profiles (is_active) WHERE is_active;

GRANT SELECT, INSERT, UPDATE, DELETE ON llm_profiles TO ares_app;
