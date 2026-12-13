import type { GuardPlatform, PolicyRule } from './policyTypes'
export interface AnalyzerConfig {
  enabled: boolean
  base_url: string
  model: string
  has_api_key: boolean
  api_key_masked: string
  schedule_interval_hours: number
  min_events_threshold: number
  lookback_hours: number
  daily_run_limit: number
  max_input_samples: number
  max_candidates_per_run: number
  timeout_seconds: number
  version: number
  updated_at: string
  updated_by: string
}
export interface AnalyzerConfigPayload extends AnalyzerConfig {
  api_key: string
  clear_api_key: boolean
  expected_version: number
  reason: string
}
export interface AnalysisJob {
  job_id: string
  trigger_mode: string
  platform: string
  status: 'running' | 'succeeded' | 'failed' | 'skipped'
  scanned_events: number
  sent_samples: number
  candidates_created: number
  candidates_rejected: number
  error_message: string
  started_at: string
  finished_at: string | null
}
export interface RuleCandidate {
  candidate_id: string
  job_id: string
  platform: GuardPlatform
  rule_json: PolicyRule
  rationale: string
  source_event_ids: string[]
  sample_excerpts: string[]
  validation_report: {
    compile_errors: string[]
    benign_collisions: string[]
    benign_corpus_count: number
    source_recall: number
    historical_hits: number
    rejection_reasons: string[]
  }
  can_block: boolean
  status: 'pending' | 'approved_observe' | 'approved_block' | 'rejected' | 'superseded'
  version: number
  policy_version_applied: number
  reviewed_by: string
  review_reason: string
  reviewed_at: string | null
  created_at: string
}
