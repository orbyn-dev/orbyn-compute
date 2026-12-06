-- Scoped compute-only worker certificates issued by a trusted account device.

CREATE TABLE scoped_workers (
    worker_device_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    issuer_device_id TEXT NOT NULL,
    worker_signing_key_b64 TEXT NOT NULL,
    worker_agreement_key_b64 TEXT NOT NULL,
    issuer_signing_key_b64 TEXT NOT NULL,
    cert_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scoped_workers_account ON scoped_workers (account_id);
