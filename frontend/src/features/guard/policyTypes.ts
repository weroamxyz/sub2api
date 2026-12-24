export type GuardPlatform = 'anthropic' | 'openai' | 'antigravity'
export type PolicyMode = 'off' | 'observe' | 'block'
export type PolicyPreset = 'lenient' | 'balanced' | 'strict' | 'custom'
export interface PolicyThresholds {
  idle_ttl_seconds: number
  reclaim_idle_seconds: number
  distill_refusal_limit: number
  distill_window_seconds: number
  deny_ttl_seconds: number
  simhash_mode: PolicyMode
  simhash_burst_limit: number
  simhash_burst_rpm: number
  simhash_similarity_percent: number
  taint_replay_mode: PolicyMode
  tenant_cap: number
  max_accounts_per_tenant: number
}
export interface PolicyRule {
  rule_id: string
  name: string
  category: string
  mode: PolicyMode
  builtin: boolean
  match_type: 'keyword_pair' | 'regex'
  pattern: string
  action_keywords: string[]
  target_keywords: string[]
  max_distance: number
  description: string
}
export interface PlatformPolicy {
  enabled: boolean
  exclusive_lease: boolean
  official_client_only: boolean
  preset: PolicyPreset
  thresholds: PolicyThresholds
  rules: PolicyRule[]
}
export interface PolicyDraft { trust_all_api_keys: boolean; trusted_api_key_ids: number[]; enabled: boolean; platforms: Record<GuardPlatform, PlatformPolicy> }
export interface PolicyDocument extends PolicyDraft {
  version: number
  updated_at: string
  updated_by: string
  benign_corpus_count: number
}
export interface PolicyValidationResult {
  valid: boolean
  can_activate_block: boolean
  errors: string[]
  benign_conflicts: {
    platform: GuardPlatform
    rule_id: string
    rule_name: string
    mode: string
    sample: string
  }[]
  recent_backtest: {
    platform: GuardPlatform
    scanned_events: number
    matched_events: number
    by_rule: { rule_id: string; matched_count: number }[]
  }
  sample_results: {
    sample: string
    matched: boolean
    matched_rules: {
      rule_id: string
      rule_name: string
      category: string
      mode: string
    }[]
  }[]
}
export interface PolicySavePayload extends PolicyDraft {
  expected_version: number
  reason: string
  force_observe_on_import: boolean
}
export interface SampleExportBundle {
  schema: 'sub2api.guard.tuning_bundle.v1'
  exported_at: string
  window_days: number
  ai_tuning_prompt: string
  policy_pack_template: Record<string, unknown>
  current_policy: PolicyDocument
  summary: {
    total_events_scanned: number
    exported_samples: number
    by_category: { category: string; count: number }[]
  }
  upstream_refusal_samples: {
    event_id: string
    occurred_at: string
    platform: string
    category: string
    stop_reason: string
    last_user_turn_redacted: string
    refusal_explanation_redacted: string
  }[]
  observe_hit_samples: unknown[]
}
