import type { PolicyDraft, PolicyPreset, PolicyRule, PlatformPolicy, GuardPlatform } from './policyTypes'
export const clonePlatform = (value: PlatformPolicy): PlatformPolicy =>
  JSON.parse(
    JSON.stringify({
      preset: value.preset,
      thresholds: value.thresholds,
      rules: value.rules
    })
  )
export function applyPreset(
  draft: PlatformPolicy,
  preset: Exclude<PolicyPreset, 'custom'>, platform: GuardPlatform = 'anthropic'
): PlatformPolicy {
  const next = clonePlatform(draft)
  const [limit, ttl, cap, burst, rpm, similarity] =
    preset === 'lenient'
      ? [5, 900, 2, 100, 50, 92]
      : preset === 'balanced'
        ? [3, 1800, 2, 60, 30, 90]
        : [2, 3600, 1, 30, 15, 85]
  if (platform !== 'anthropic') {
    const [limit, ttl, cap, burst, rpm, similarity] = preset === 'lenient' ? [10,900,3,200,100,95] : preset === 'balanced' ? [5,1800,2,120,60,92] : [3,3600,1,80,40,90]
    return {preset, rules: [], thresholds: {distill_refusal_limit: limit, distill_window_seconds:600, deny_ttl_seconds:ttl, tenant_cap:cap, simhash_burst_limit:burst, simhash_burst_rpm:rpm, simhash_similarity_percent:similarity, simhash_mode:preset === 'strict' ? 'observe' : 'off', taint_replay_mode:preset === 'strict' ? 'observe' : 'off'}}
  }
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
            preset === 'lenient'
              ? 'observe'
              : 'block'
        }
      : rule
  )
  return next
}
function importPlatformPack(text: string, draft: PlatformPolicy, observe: boolean): PlatformPolicy {
  const pack = JSON.parse(text)
  if (
    !pack ||
    typeof pack !== 'object' ||
    Array.isArray(pack) ||
    (pack.schema && pack.schema !== 'sub2api.guard.policy_pack.v1') ||
    (!pack.rules && !pack.thresholds)
  )
    throw new Error('invalid_pack')
  const next = clonePlatform(draft)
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
      if (existing?.builtin) {
        const fields = ['name','category','match_type','pattern','action_keywords','target_keywords','max_distance','description'] as const
        if (fields.some(key => JSON.stringify(existing[key]) !== JSON.stringify(raw[key]))) throw new Error('builtin_import')
        existing.mode = raw.mode
        continue
      }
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

export const GUARD_PLATFORMS: GuardPlatform[] = ['anthropic', 'openai', 'antigravity']
export const cloneDraft = (value: PolicyDraft): PolicyDraft => JSON.parse(JSON.stringify({platforms:value.platforms}))
export function importPolicyPack(text: string, draft: PolicyDraft, observe: boolean, selected: GuardPlatform = 'anthropic'): PolicyDraft {
  const pack = JSON.parse(text)
  if (!pack || typeof pack !== 'object' || Array.isArray(pack) || (pack.schema && pack.schema !== 'sub2api.guard.policy_pack.v1')) throw new Error('invalid_pack')
  const next = cloneDraft(draft)
  const apply = (part: Record<string, unknown>, platform: GuardPlatform): PlatformPolicy => {
    if (!part || typeof part !== 'object' || Array.isArray(part)) throw new Error('invalid_pack')
    let base = next.platforms[platform]
    if (part.preset && part.preset !== 'custom') {
      if (!['lenient','balanced','strict'].includes(String(part.preset))) throw new Error('invalid_preset')
      base = applyPreset(base, part.preset as Exclude<PolicyPreset,'custom'>, platform)
    }
    if (!part.rules && !part.thresholds && !part.preset) throw new Error('invalid_pack')
    return part.rules || part.thresholds ? importPlatformPack(JSON.stringify(part), base, observe) : base
  }
  if (pack.platforms) {
    if (typeof pack.platforms !== 'object' || Array.isArray(pack.platforms) || !Object.keys(pack.platforms).length) throw new Error('invalid_pack')
    for (const key of Object.keys(pack.platforms)) {
      if (!GUARD_PLATFORMS.includes(key as GuardPlatform)) throw new Error('invalid_platform')
      const platform = key as GuardPlatform
      next.platforms[platform] = apply(pack.platforms[key], platform)
    }
  } else {
    if (pack.platform && !GUARD_PLATFORMS.includes(pack.platform)) throw new Error('invalid_platform')
    if (pack.platform && pack.platform !== selected) throw new Error('platform_mismatch')
    next.platforms[selected] = apply(pack, selected)
  }
  return next
}
