-- Wazuh, TheHive, Cortex and Shuffle can be set up in the ARES UI too. For these a row with a
-- secret replaces the whole .env entry: a stored address is never combined with a key from .env.
ALTER TABLE integration_settings DROP CONSTRAINT integration_settings_name_check;
ALTER TABLE integration_settings ADD CONSTRAINT integration_settings_name_check
    CHECK (name IN ('virustotal', 'otx', 'abuseipdb', 'wazuh', 'thehive', 'cortex', 'shuffle'));

ALTER TABLE integration_settings
    -- Cortex only.
    ADD COLUMN analyzer_id     text NULL CHECK (char_length(analyzer_id) BETWEEN 1 AND 128),
    -- Wazuh only: SHA-256 of a random 256-bit token. ARES only has to recognise it, so it keeps no copy.
    ADD COLUMN token_hash      bytea NULL CHECK (octet_length(token_hash) = 32),
    -- Result of the last real call or test; cleared when the settings change.
    ADD COLUMN last_status     text NULL CHECK (last_status IN ('ok', 'error')),
    ADD COLUMN last_checked_at timestamptz NULL,
    ADD COLUMN last_error      text NULL;
