import type { PlatformPolicy, PolicyDocument } from '../policyTypes'
import type { EventDetail, Evidence, Overview, Runtime, TriggerEvent } from '../types'
export const now = '2026-12-11T10:00:00.000Z'
export function platformPolicyFixture(overrides: Partial<PlatformPolicy> = {}): PlatformPolicy {
  return {
    enabled: true,
    exclusive_lease: true,
    official_client_only: false,
    preset: 'balanced',
    thresholds: {
      distill_refusal_limit: 3,
      distill_window_seconds: 600,
      deny_ttl_seconds: 1800,
      simhash_mode: 'block',
      simhash_burst_limit: 5,
      simhash_burst_rpm: 10,
      simhash_similarity_percent: 90,
      taint_replay_mode: 'block',
      max_accounts_per_tenant: 1,
      tenant_cap: 2,
      idle_ttl_seconds: 1800,
      reclaim_idle_seconds: 180,
    },
    rules: [],
    ...overrides,
  }
}
export function policyFixture(overrides: Partial<PolicyDocument> = {}): PolicyDocument {
  return {
    trust_all_api_keys: true,
    trusted_api_key_ids: [],
    enabled: true,
    version: 3,
    updated_at: now,
    updated_by: 'admin',
    benign_corpus_count: 30,
    platforms: {
      anthropic: platformPolicyFixture(),
      openai: platformPolicyFixture({
        thresholds: {
          ...platformPolicyFixture().thresholds,
          distill_refusal_limit: 5,
          simhash_mode: 'off',
          taint_replay_mode: 'off',
        },
      }),
      antigravity: platformPolicyFixture({
        official_client_only: false,
        thresholds: {
          ...platformPolicyFixture().thresholds,
          distill_refusal_limit: 5,
          simhash_mode: 'off',
          taint_replay_mode: 'off',
        },
      }),
    },
    ...overrides,
  }
}
export function event(overrides: Partial<TriggerEvent> = {}): TriggerEvent {
  return {
    event_id: 'event-1',
    occurred_at: now,
    logical_request_id: 'request-1',
    provider_request_id: 'provider-1',
    platform: 'anthropic',
    inbound_protocol: 'anthropic',
    request_path: '/v1/messages',
    model: 'claude',
    api_key_id: 1,
    api_key_name: 'Gateway',
    tenant_key: 'tenant-1',
    tenant_label: 'user:101',
    tenant_trust: 'T1',
    tenant_source: 'trusted_header',
    account_id: 8,
    account_name: 'Account 8',
    stage: 'upstream',
    signal_source: 'anthropic',
    category: 'frontier_llm',
    provider_reason: 'refusal',
    severity: 'high',
    decision: 'quarantine_tenant',
    action_status: 'applied',
    http_status_upstream: 200,
    http_status_client: 200,
    stop_reason: 'refusal',
    summary: 'Policy signal',
    evidence_status: 'available',
    deny_id: 'deny-1',
    taint_id: 'taint-1',
    quarantine_id: 'quarantine-1',
    parent_event_id: 'parent-1',
    proxy_id: 2,
    proxy_name: 'Proxy 2',
    egress_mode: 'proxy',
    rule_ids: ['rule-1'],
    no_replay: true,
    ...overrides,
  }
}
export function detail(overrides: Partial<EventDetail> = {}): EventDetail {
  return {
    event: event(),
    threshold: { window_seconds: 600, observed_count: 3, limit: 3 },
    evidence_meta: { status: 'available', expires_at: '2099-01-01T00:00:00Z' },
    timeline: [
      {
        event_id: 'parent-1',
        occurred_at: now,
        stage: 'ingress',
        category: 'taint_replay',
        decision: 'block_request',
        summary: 'Previous risk',
      },
    ],
    ...overrides,
  }
}
export function evidence(): Evidence {
  return {
    event_id: 'event-1',
    evidence_status: 'available',
    expires_at: '2099-01-01T00:00:00Z',
    snapshot: {
      request: {
        last_user_turn: {
          message_index: 0,
          role: 'user',
          text_preview: '<script>alert(1)</script>',
          truncated: true,
        },
        context: {
          message_count: 1,
          user_turn_count: 1,
          system_summary: 'Redacted',
          tool_names: ['read'],
          tool_count: 1,
        },
        matched_spans: [
          {
            rule_id: 'rule-1',
            source: 'user_message',
            message_index: 0,
            excerpt_redacted: '[REDACTED] matched excerpt',
          },
        ],
      },
      trigger: {
        rule_ids: ['rule-1'],
        reason_code: 'SIMILAR_PROMPT',
        similarity: { near_template_count: 3, comparable_samples: 5, window_seconds: 600, rpm: 0.5 },
        taint: { parent_event_id: 'parent-1', matched_lineage: true },
      },
      upstream: {
        http_status: 200,
        stop_reason: 'refusal',
        finish_reason: null,
        stop_details_redacted: { explanation: '<img src=x onerror=alert(1)>' },
        error_redacted: null,
        refusal_preview: 'Cannot assist with this request',
      },
      capture: { redacted: true, truncated: false, omitted_paths: ['secrets'] },
    },
  }
}
export function runtime(): Runtime {
  return {
    as_of: now,
    lease_mode: 'pressure_reclaim',
    idle_ttl_seconds: 1800,
    reclaim_idle_seconds: 180,
    leases: [
      {
        account_id: 8,
        account_name: 'Account 8',
        platform: 'anthropic',
        tenant_key: 'tenant-1',
        tenant_label: 'user:101',
        tenant_trust: 'T1',
        inflight: 1,
        acquired_at: now,
        last_activity_at: now,
        idle_expires_at: now,
        reclaimable: false,
      },
    ],
    denies: [
      {
        deny_id: 'deny-1',
        api_key_id: 1,
        tenant_key: 'tenant-1',
        tenant_label: 'user:101',
        tenant_trust: 'T1',
        category: 'frontier_llm',
        reason: 'Repeated refusal',
        status: 'active',
        expires_at: now,
        version: 4,
        source_event_id: 'event-1',
      },
    ],
    taints: [
      {
        taint_id: 'taint-1',
        api_key_id: 1,
        tenant_key: 'tenant-1',
        tenant_label: 'user:101',
        category: 'reasoning_extraction',
        status: 'active',
        expires_at: now,
        version: 5,
        parent_event_id: 'parent-1',
      },
    ],
    quarantines: [
      {
        quarantine_id: 'quarantine-1',
        account_id: 8,
        account_name: 'Account 8',
        platform: 'anthropic',
        reason_code: 'TOS_VIOLATION',
        reason: 'Terms signal',
        status: 'active',
        created_at: now,
        version: 6,
        source_event_id: 'event-1',
      },
    ],
  }
}
export function overview(): Overview {
  return {
    window: { start_time: now, end_time: now, granularity: '1h' },
    as_of: now,
    kpis: {
      evaluated_requests: 100,
      triggered_requests: 3,
      trigger_events: 4,
      precheck_blocked_requests: 1,
      upstream_refused_requests: 2,
      distillation_or_reasoning_requests: 2,
      account_terminal_events: 0,
      throttled_or_busy_requests: 1,
      trigger_rate: 0.03,
    },
    trends: [
      {
        bucket_start: now,
        triggered_requests: 3,
        precheck_blocked: 1,
        upstream_refused: 2,
        account_terminal: 0,
        by_platform: { anthropic: 3 },
        by_category: { frontier_llm: 2, cyber: 1 },
      },
    ],
    top_tenants: [
      {
        api_key_id: 1,
        api_key_name: 'Gateway',
        tenant_key: 'tenant-1',
        tenant_label: 'user:101',
        tenant_trust: 'T1',
        triggered_requests: 3,
        blocked_requests: 1,
        latest_event_id: 'event-1',
      },
    ],
    top_categories: [{ category: 'frontier_llm', count: 2 }],
    top_rules: [{ rule_id: 'rule-1', count: 2 }],
    runtime_summary: {
      active_leases: 1,
      active_tenant_denies: 1,
      active_taints: 1,
      active_account_quarantines: 1,
    },
  }
}
