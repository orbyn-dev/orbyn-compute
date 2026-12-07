-- Phase 1a: store optional v2 CAS-backed ManifestRef alongside v1 inline sealed_manifest.
ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS manifest_ref_json JSONB;
