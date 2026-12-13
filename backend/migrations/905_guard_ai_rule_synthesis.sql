-- Dedicated analyzer configuration. Ciphertext is never exposed by management APIs.
CREATE TABLE IF NOT EXISTS guard_analyzer_config (
 id TEXT PRIMARY KEY CHECK (id='active'), enabled BOOLEAN NOT NULL DEFAULT FALSE,
 base_url TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',
 api_key_ciphertext TEXT NOT NULL DEFAULT '', api_key_masked TEXT NOT NULL DEFAULT '',
 schedule_interval_hours INTEGER NOT NULL DEFAULT 24, min_events_threshold INTEGER NOT NULL DEFAULT 3,
 lookback_hours INTEGER NOT NULL DEFAULT 48, daily_run_limit INTEGER NOT NULL DEFAULT 4,
 max_input_samples INTEGER NOT NULL DEFAULT 40, max_candidates_per_run INTEGER NOT NULL DEFAULT 5,
 timeout_seconds INTEGER NOT NULL DEFAULT 60, version INTEGER NOT NULL DEFAULT 1,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_by TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS guard_analysis_jobs (
 job_id TEXT PRIMARY KEY, trigger_mode TEXT NOT NULL, platform TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
 window_start TIMESTAMPTZ NOT NULL, window_end TIMESTAMPTZ NOT NULL,
 scanned_events INTEGER NOT NULL DEFAULT 0, sent_samples INTEGER NOT NULL DEFAULT 0,
 candidates_created INTEGER NOT NULL DEFAULT 0, candidates_rejected INTEGER NOT NULL DEFAULT 0,
 model TEXT NOT NULL DEFAULT '', prompt_version TEXT NOT NULL DEFAULT 'v1', policy_base_version INTEGER NOT NULL DEFAULT 0,
 error_message TEXT NOT NULL DEFAULT '', triggered_by TEXT NOT NULL DEFAULT 'system',
 started_at TIMESTAMPTZ NOT NULL, finished_at TIMESTAMPTZ,
 source_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS guard_analysis_jobs_time ON guard_analysis_jobs(started_at DESC);
CREATE INDEX IF NOT EXISTS guard_analysis_jobs_status ON guard_analysis_jobs(status,started_at DESC);
CREATE TABLE IF NOT EXISTS guard_rule_candidates (
 candidate_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, platform TEXT NOT NULL,
 rule_json JSONB NOT NULL, rule_signature TEXT NOT NULL, rationale TEXT NOT NULL DEFAULT '',
 source_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb, sample_excerpts JSONB NOT NULL DEFAULT '[]'::jsonb,
 validation_report JSONB NOT NULL DEFAULT '{}'::jsonb, can_block BOOLEAN NOT NULL DEFAULT FALSE,
 status TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, policy_version_applied INTEGER NOT NULL DEFAULT 0,
 reviewed_by TEXT NOT NULL DEFAULT '', review_reason TEXT NOT NULL DEFAULT '', reviewed_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS guard_rule_candidates_status ON guard_rule_candidates(status,created_at DESC);
CREATE INDEX IF NOT EXISTS guard_rule_candidates_platform ON guard_rule_candidates(platform,status,created_at DESC);
CREATE INDEX IF NOT EXISTS guard_rule_candidates_job ON guard_rule_candidates(job_id);
CREATE UNIQUE INDEX IF NOT EXISTS guard_rule_candidates_pending_unique ON guard_rule_candidates(platform,rule_signature) WHERE status='pending';
