import type {
  ActionKind,
  ActionTarget,
  KPIs,
  RequestQuery,
  Runtime,
  TimeRange,
  TimeWindow,
  TrendBucket,
  TriggerFilters,
} from './types'

export const PLATFORMS = ['anthropic', 'antigravity', 'openai'] as const
export const TREND_CATEGORIES = [
  'frontier_llm',
  'reasoning_extraction',
  'cyber',
  'content_filter',
  'csam',
  'cbrn',
  'bio',
  'jailbreak',
  'refusal_fingerprint',
  'refusal_fingerprint_near',
  'taint_replay',
  'simhash_burst',
  'tos_violation',
  'other',
] as const
export const CATEGORIES = [
  ...TREND_CATEGORIES,
  'cryptanalysis',
  'general_harms',
  'null',
  'account_on_hold',
  'organization_disabled',
  'account_deactivated',
  'tenant_frozen',
  'lease_busy',
  'account_quarantined',
  'guard_unavailable',
  'validation_required',
  'verify_account',
  'account_suspended',
  'user_disabled',
  'unofficial_client',
] as const
export const STAGES = ['ingress', 'upstream', 'terminal', 'lease', 'egress'] as const
export const DECISIONS = ['observe', 'observe_request', 'block_request', 'throttle', 'quarantine_tenant', 'quarantine_account'] as const
export const KPI_KEYS: (keyof KPIs)[] = [
  'evaluated_requests',
  'triggered_requests',
  'trigger_events',
  'trigger_rate',
  'precheck_blocked_requests',
  'upstream_refused_requests',
  'distillation_or_reasoning_requests',
  'account_terminal_events',
  'throttled_or_busy_requests',
]
export function emptyFilters(): TriggerFilters {
  return {
    platform: '',
    stage: '',
    category: '',
    decision: '',
    api_key_id: '',
    tenant_key: '',
    account_id: '',
    request_id: '',
    keyword: '',
  }
}
export function resolveTimeWindow(range: TimeRange, now = Date.now()): TimeWindow {
  const hours = { '1h': 1, '24h': 24, '7d': 168 }[range]
  return {
    start_time: new Date(now - hours * 3600000).toISOString(),
    end_time: new Date(now).toISOString(),
    granularity: range === '1h' ? '5m' : range === '24h' ? '1h' : '1d',
  }
}
export function positiveID(value: string): number | undefined {
  if (!value.trim()) return undefined
  if (!/^\d+$/.test(value.trim()) || !Number.isSafeInteger(Number(value)) || Number(value) <= 0)
    throw new Error('invalid_id')
  return Number(value)
}
export function requestQuery(
  filters: TriggerFilters,
  window: TimeWindow,
  page: number,
  pageSize: number
): RequestQuery {
  const params: RequestQuery = {
    start_time: window.start_time,
    end_time: window.end_time,
    page: Math.max(1, page),
    page_size: pageSize,
  }
  for (const key of [
    'platform',
    'stage',
    'category',
    'decision',
    'tenant_key',
    'request_id',
    'keyword',
  ] as const) {
    if (filters[key].trim()) params[key] = filters[key].trim()
  }
  const apiKey = positiveID(filters.api_key_id)
  const account = positiveID(filters.account_id)
  if (apiKey !== undefined) params.api_key_id = apiKey
  if (account !== undefined) params.account_id = account
  return params
}
export function formatTime(value?: string | null, locale = 'en'): string {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString(locale)
}
export function formatMetric(key: keyof KPIs, value: number, locale = 'en'): string {
  return key === 'trigger_rate'
    ? new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 2 }).format(value)
    : new Intl.NumberFormat(locale).format(value)
}
export function categoryClass(category: string): string {
  if (['cyber', 'tos_violation'].includes(category))
    return 'bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-200'
  if (['frontier_llm', 'reasoning_extraction'].includes(category))
    return 'bg-violet-100 text-violet-800 dark:bg-violet-950 dark:text-violet-200'
  return 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-200'
}
export function safeJSON(value: unknown): string {
  return value == null ? '—' : typeof value === 'string' ? value : JSON.stringify(value, null, 2)
}
// Stack categories rather than lifecycle counts: a request can be blocked and refused.
export function trendDatasets(buckets: TrendBucket[], label: (category: string) => string) {
  const colors = ['#8b5cf6', '#6366f1', '#ef4444', '#f59e0b', '#06b6d4', '#ec4899', '#f97316', '#64748b']
  return TREND_CATEGORIES.map((category, index) => ({
    label: label(category),
    backgroundColor: colors[index % colors.length],
    data: buckets.map((bucket) => bucket.by_category?.[category] ?? 0),
    borderRadius: 2,
  }))
}
export function resolveAction(runtime: Runtime, kind: ActionKind, id: string): ActionTarget | null {
  if (kind === 'lease') {
    const item = runtime.leases.find((item) => String(item.account_id) === id)
    return item ? { kind, id, version: 0, label: item.account_name || String(item.account_id) } : null
  }
  if (kind === 'deny') {
    const item = runtime.denies.find((item) => item.deny_id === id && item.status === 'active')
    return item ? { kind, id, version: item.version, label: item.tenant_label || item.tenant_key } : null
  }
  if (kind === 'taint') {
    const item = runtime.taints.find((item) => item.taint_id === id && item.status === 'active')
    return item ? { kind, id, version: item.version, label: item.tenant_label || item.tenant_key } : null
  }
  const item = runtime.quarantines.find((item) => item.quarantine_id === id && item.status === 'active')
  return item
    ? { kind, id, version: item.version, label: item.account_name || String(item.account_id) }
    : null
}
