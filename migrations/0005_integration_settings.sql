-- Provider settings edited in the ARES UI. A NULL column falls back to .env.
CREATE TABLE integration_settings (
    name        text PRIMARY KEY CHECK (name IN ('virustotal', 'otx', 'abuseipdb')),
    enabled     boolean NOT NULL DEFAULT true,
    -- AES-256-GCM with ENCRYPTION_KEY: 12-byte nonce || ciphertext+tag; the provider name is the AAD.
    api_key_enc bytea NULL,
    key_last4   text NULL,
    base_url    text NULL,
    updated_by  uuid NOT NULL REFERENCES users(id),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON integration_settings TO ares_app;
