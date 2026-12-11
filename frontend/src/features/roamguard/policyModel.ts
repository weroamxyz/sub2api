import type { PolicyDraft, PolicyPreset, PolicyRule } from './policyTypes'
export const cloneDraft = (value: PolicyDraft): PolicyDraft =>
  JSON.parse(
    JSON.stringify({
      preset: value.preset,
      thresholds: value.thresholds,
      rules: value.rules
    })
  )
export function applyPreset(
  draft: PolicyDraft,
  preset: Exclude<PolicyPreset, 'custom'>
): PolicyDraft {
  const next = cloneDraft(draft)
  const [limit, ttl, cap, burst, rpm, similarity] =
    preset === 'lenient'
      ? [5, 900, 2, 100, 50, 92]
      : preset === 'balanced'
        ? [3, 1800, 2, 60, 30, 90]
        : [2, 3600, 1, 30, 15, 85]
  next.preset = preset
  Object.assign(next.thresholds, {
    distill_refusal_limit: limit,
    distill_window_seconds: 600,
    deny_ttl_seconds: ttl,
    tenant_cap: cap,
    simhash_mode: preset === 'lenient' ? 'observe' : 'block',
    taint_replay_mode: 'block',
    simhash_burst_limit: burst,
    simhash_burst_rpm: rpm,
    simhash_similarity_percent: similarity
  })
  next.rules = next.rules.map((rule) =>
    rule.builtin
      ? {
          ...rule,
          mode:
            preset === 'lenient' && rule.rule_id === 'hidden_reasoning_extraction_v1'
              ? 'observe'
              : 'block'
        }
      : rule
  )
  return next
}
export function importPolicyPack(text: string, draft: PolicyDraft, observe: boolean): PolicyDraft {
  const pack = JSON.parse(text)
  if (
    !pack ||
    typeof pack !== 'object' ||
    Array.isArray(pack) ||
    (pack.schema && pack.schema !== 'roamguard.policy_pack.v1') ||
    (!pack.rules && !pack.thresholds)
  )
    throw new Error('invalid_pack')
  const next = cloneDraft(draft)
  if (pack.thresholds) {
    if (typeof pack.thresholds !== 'object' || Array.isArray(pack.thresholds))
      throw new Error('invalid_pack')
    for (const [key, value] of Object.entries(pack.thresholds)) {
      if (
        !Object.prototype.hasOwnProperty.call(next.thresholds, key) ||
        typeof value !== typeof next.thresholds[key as keyof typeof next.thresholds]
      )
        throw new Error('invalid_pack')
    }
    Object.assign(next.thresholds, pack.thresholds)
  }
  if (pack.rules) {
    if (!Array.isArray(pack.rules)) throw new Error('invalid_pack')
    const ids = new Set<string>()
    for (const raw of pack.rules) {
      if (
        !raw ||
        typeof raw.rule_id !== 'string' ||
        !raw.rule_id.trim() ||
        ids.has(raw.rule_id) ||
        typeof raw.name !== 'string' ||
        !raw.name.trim() ||
        typeof raw.category !== 'string' ||
        !['off', 'observe', 'block'].includes(raw.mode) ||
        !['keyword_pair', 'regex'].includes(raw.match_type) ||
        typeof raw.pattern !== 'string' ||
        !Array.isArray(raw.action_keywords) ||
        !raw.action_keywords.every((s: unknown) => typeof s === 'string') ||
        !Array.isArray(raw.target_keywords) ||
        !raw.target_keywords.every((s: unknown) => typeof s === 'string') ||
        !Number.isFinite(raw.max_distance) ||
        typeof raw.description !== 'string'
      )
        throw new Error('invalid_pack')
      ids.add(raw.rule_id)
      const existing = next.rules.find((rule) => rule.rule_id === raw.rule_id)
      if (existing?.builtin) throw new Error('builtin_import')
      const rule: PolicyRule = {
        ...raw,
        builtin: false,
        mode: observe ? 'observe' : raw.mode
      }
      const index = next.rules.findIndex((r) => r.rule_id === rule.rule_id)
      if (index < 0) next.rules.push(rule)
      else next.rules[index] = rule
    }
  }
  next.preset = 'custom'
  return next
}
