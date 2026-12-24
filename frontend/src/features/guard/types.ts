export type Platform = 'anthropic' | 'antigravity' | 'openai'
export type TenantTrust = 'T1' | 'T2' | 'T3'
export type TimeRange = '1h' | '24h' | '7d'
export type Granularity = '5m' | '1h' | '1d'
export interface TimeWindow {
  start_time: string
  end_time: string
  granularity: Granularity
}
export interface OverviewQuery extends TimeWindow {
  platform?: string
  category?: string
  api_key_id?: number
}
export interface TriggerFilters {
  platform: string
  stage: string
  category: string
  decision: string
  api_key_id: string
  tenant_key: string
  account_id: string
  request_id: string
  keyword: string
}
export interface RequestQuery extends Omit<TimeWindow, 'granularity'> {
  page: number
  page_size: number
  platform?: string
  stage?: string
  category?: string
  decision?: string
  api_key_id?: number
  tenant_key?: string
  account_id?: number
  request_id?: string
  keyword?: string
}
export interface KPIs {
  evaluated_requests: number
  triggered_requests: number
  trigger_events: number
  precheck_blocked_requests: number
  upstream_refused_requests: number
  distillation_or_reasoning_requests: number
  account_terminal_events: number
  throttled_or_busy_requests: number
  trigger_rate: number
}
export interface TrendBucket {
  bucket_start: string
  triggered_requests: number
  precheck_blocked: number
  upstream_refused: number
  account_terminal: number
  by_platform: Record<string, number>
  by_category: Record<string, number>
}
export interface TopTenant {
  api_key_id: number
  api_key_name: string
  tenant_key: string
  tenant_label: string
  tenant_trust: TenantTrust
  triggered_requests: number
  blocked_requests: number
  latest_event_id: string
}
export interface Overview {
  window: TimeWindow
  as_of: string
  kpis: KPIs
  trends: TrendBucket[]
  top_tenants: TopTenant[]
  top_categories: { category: string; count: number }[]
  top_rules: { rule_id: string; count: number }[]
  runtime_summary: {
    active_leases: number
    active_tenant_denies: number
    active_taints: number
    active_account_quarantines: number
  }
}
export interface TriggerEvent {
  event_id: string
  occurred_at: string
  logical_request_id: string
  provider_request_id: string
  platform: string
  inbound_protocol: string
  request_path: string
  model: string
  api_key_id: number
  api_key_name: string
  tenant_key: string
  tenant_label: string
  tenant_trust: TenantTrust
  tenant_source: string
  account_id: number
  account_name: string
  stage: string
  signal_source: string
  category: string
  provider_reason: string
  severity: string
  decision: string
  action_status: string
  http_status_upstream: number
  http_status_client: number
  stop_reason: string
  summary: string
  evidence_status: string
  deny_id?: string
  taint_id?: string
  quarantine_id?: string
  parent_event_id: string | null
  proxy_id?: number | null
  proxy_name?: string
  egress_mode?: string
  rule_ids?: string[]
  no_replay?: boolean
  effective_until?: string | null
}
export interface RequestPage {
  items: TriggerEvent[]
  total: number
  page: number
  page_size: number
  pages: number
}
export interface EventDetail {
  event: TriggerEvent
  threshold?: { window_seconds: number; observed_count: number; limit: number } | null
  evidence_meta: { status: string; expires_at?: string | null }
  timeline: {
    event_id: string
    occurred_at: string
    stage: string
    category: string
    decision: string
    summary: string
  }[]
}
export interface TriggerClientAttribution {
  ua?: string
  originator?: string
  family?: string
  detected_family?: string
  source?: string
  assurance?: string
}
export interface EvidenceSnapshot {
  request?: {
    last_user_turn?: { message_index: number; role: string; text_preview: string; truncated: boolean }
    context?: {
      message_count: number
      user_turn_count: number
      system_summary: string
      tool_names: string[]
      tool_count: number
    }
    matched_spans?: { rule_id: string; source: string; message_index: number; excerpt_redacted: string }[]
  }
  trigger?: {
    rule_ids: string[]
    reason_code: string
    client?: TriggerClientAttribution
    similarity?: {
      near_template_count: number
      comparable_samples: number
      window_seconds: number
      rpm: number
    }
    taint?: { parent_event_id: string | null; matched_lineage: boolean }
  }
  upstream?: {
    http_status: number
    stop_reason: string
    finish_reason: string | null
    stop_details_redacted: unknown
    error_redacted: unknown
    refusal_preview: string
  }
  capture?: { redacted: boolean; truncated: boolean; omitted_paths: string[] }
}
export interface Evidence {
  event_id: string
  evidence_status: string
  expires_at?: string | null
  snapshot?: EvidenceSnapshot | null
}
export interface Lease {
  account_id: number
  account_name: string
  platform: string
  tenant_key: string
  tenant_label: string
  tenant_trust: TenantTrust
  inflight: number
  acquired_at: string
  last_activity_at: string
  idle_expires_at: string
  reclaimable: boolean
  epoch: number
}
export interface TenantDeny {
  deny_id: string
  api_key_id: number
  api_key_name: string
  tenant_key: string
  tenant_label: string
  tenant_trust: TenantTrust
  tenant_source: string
  account_id: number | null
  account_name: string
  platform: string
  category: string
  reason_code: string
  reason: string
  status: string
  expires_at: string | null
  version: number
  source_event_id: string
}
export interface Taint {
  taint_id: string
  api_key_id: number
  api_key_name: string
  tenant_key: string
  tenant_label: string
  tenant_trust: TenantTrust
  tenant_source: string
  account_id: number | null
  account_name: string
  platform: string
  category: string
  reason_code: string
  status: string
  expires_at: string | null
  version: number
  parent_event_id: string | null
}
export interface AccountQuarantine {
  quarantine_id: string
  account_id: number
  account_name: string
  platform: string
  reason_code: string
  reason: string
  status: string
  created_at: string
  version: number
  source_event_id: string
}
export interface Runtime {
	trust_all_api_keys: boolean
	guard_enabled: boolean
	platform_enabled: Record<Platform, boolean>
	exclusive_lease: Record<Platform, boolean>
  as_of: string
  lease_mode: string
  idle_ttl_seconds: number
  reclaim_idle_seconds: number
  leases: Lease[]
  denies: TenantDeny[]
  taints: Taint[]
  quarantines: AccountQuarantine[]
}
export type ActionKind = 'lease' | 'deny' | 'taint' | 'quarantine' | 'fingerprint_block' | 'fingerprint_dismiss' | 'candidate_observe' | 'candidate_block' | 'candidate_reject'
export interface ActionTarget {
  kind: ActionKind
  id: string
  version: number
  label: string
}
export interface ActionPayload {
  reason: string
  expected_version: number
}
export interface ActionResult {
  released?: boolean
  account_id?: number
  candidate_id?: string
  policy_version?: number
 fingerprint_id?: string
  deny_id?: string
  taint_id?: string
  quarantine_id?: string
  status?: string
  version?: number
  account_schedulable?: boolean
}

export interface RefusalFingerprint {
 fingerprint_id: string
 platform: Platform
 exact_hash: string
 category: string
 status: 'observed' | 'blocked' | 'dismissed'
 tenant_count: number
 hit_count: number
 sample_excerpt: string
 source_event_id: string
 confirmed_by: string
 first_seen_at: string
 last_seen_at: string
 expires_at: string
 version: number
}
