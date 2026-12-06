-- 60-second single-use pairing codes hashed with BLAKE3 (never persisted in plaintext).
CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash       TEXT PRIMARY KEY,
    account_id      TEXT NOT NULL,
    account_email   TEXT NOT NULL,
    engine_url      TEXT NOT NULL,
    hub_url         TEXT NOT NULL,
    suggested_name  TEXT,
    expires_at      TIMESTAMPTZ NOT NULL,
    redeemed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS pairing_codes_expires_idx
    ON pairing_codes (expires_at);
