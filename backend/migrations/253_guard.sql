-- Roamguard owns these tables independently of billing and usage logs.
CREATE TABLE IF NOT EXISTS guard_events (
 event_id TEXT PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL,
 logical_request_id TEXT NOT NULL, provider_request_id TEXT NOT NULL DEFAULT '',
 platform TEXT NOT NULL, stage TEXT NOT NULL, category TEXT NOT NULL, decision TEXT NOT NULL,
 api_key_id BIGINT NOT NULL, tenant_key TEXT NOT NULL, account_id BIGINT NOT NULL DEFAULT 0,
 summary TEXT NOT NULL DEFAULT '', event JSONB NOT NULL,
 evidence_snapshot JSONB, evidence_expires_at TIMESTAMPTZ NOT NULL,
 threshold JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS guard_events_time ON guard_events(occurred_at DESC,event_id DESC);
CREATE INDEX IF NOT EXISTS guard_events_tenant ON guard_events(api_key_id,tenant_key,occurred_at DESC);
CREATE INDEX IF NOT EXISTS guard_events_account ON guard_events(account_id,occurred_at DESC);
CREATE INDEX IF NOT EXISTS guard_events_category ON guard_events(platform,category,occurred_at DESC);
CREATE INDEX IF NOT EXISTS guard_events_request ON guard_events(logical_request_id);
CREATE INDEX IF NOT EXISTS guard_events_provider_request ON guard_events(provider_request_id);
CREATE TABLE IF NOT EXISTS guard_denies (
 id TEXT PRIMARY KEY, tenant_key TEXT NOT NULL, api_key_id BIGINT NOT NULL,
 account_id BIGINT NOT NULL DEFAULT 0, status TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
 created_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ, payload JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS guard_taints (LIKE guard_denies INCLUDING ALL);
CREATE TABLE IF NOT EXISTS guard_account_quarantines (LIKE guard_denies INCLUDING ALL);
CREATE INDEX IF NOT EXISTS guard_denies_active ON guard_denies(tenant_key,expires_at) WHERE status='active';
CREATE INDEX IF NOT EXISTS guard_taints_active ON guard_taints(tenant_key,expires_at) WHERE status='active';
CREATE INDEX IF NOT EXISTS guard_account_quarantines_active ON guard_account_quarantines(account_id) WHERE status='active';
CREATE TABLE IF NOT EXISTS guard_admin_actions (
 id TEXT PRIMARY KEY, occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), actor TEXT NOT NULL,
 action TEXT NOT NULL, target_id TEXT NOT NULL, reason TEXT NOT NULL,
 previous_version INTEGER, next_version INTEGER
);
CREATE INDEX IF NOT EXISTS guard_admin_actions_target ON guard_admin_actions(target_id,occurred_at DESC);
