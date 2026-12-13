-- Refusal templates contain only HMAC tenant identifiers and redacted excerpts.
CREATE TABLE IF NOT EXISTS guard_refusal_fingerprints (
 fingerprint_id TEXT PRIMARY KEY,
 platform TEXT NOT NULL,
 exact_hash TEXT NOT NULL,
 simhash BIGINT NOT NULL,
 category TEXT NOT NULL,
 status TEXT NOT NULL CHECK (status IN ('observed','blocked','dismissed')),
 tenant_count INTEGER NOT NULL DEFAULT 1,
 tenant_keys JSONB NOT NULL DEFAULT '[]'::jsonb,
 hit_count INTEGER NOT NULL DEFAULT 1,
 sample_excerpt TEXT NOT NULL DEFAULT '',
 source_event_id TEXT NOT NULL DEFAULT '',
 confirmed_by TEXT NOT NULL DEFAULT '',
 first_seen_at TIMESTAMPTZ NOT NULL,
 last_seen_at TIMESTAMPTZ NOT NULL,
 expires_at TIMESTAMPTZ NOT NULL,
 version INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX IF NOT EXISTS guard_refusal_fingerprints_exact ON guard_refusal_fingerprints(platform,exact_hash);
CREATE INDEX IF NOT EXISTS guard_refusal_fingerprints_active ON guard_refusal_fingerprints(platform,status,expires_at);

-- Internal HMAC attribution for the bounded creation rate, never exposed by APIs.
ALTER TABLE guard_refusal_fingerprints ADD COLUMN IF NOT EXISTS creator_key TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS guard_refusal_fingerprints_creations ON guard_refusal_fingerprints(platform,creator_key,first_seen_at);
