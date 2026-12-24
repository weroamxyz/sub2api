import builtinDefinitions from "../../../../backend/internal/guard/testdata/builtin_rules.json"
import type { PolicyDraft, PolicyPreset, PolicyRule, PlatformPolicy, GuardPlatform } from './policyTypes'
export const clonePlatform = (value: PlatformPolicy, platform?: GuardPlatform): PlatformPolicy =>
  JSON.parse(
    JSON.stringify({
      enabled: value.enabled ?? true,
      exclusive_lease: value.exclusive_lease ?? true,
      official_client_only:
        platform && platform !== 'antigravity' ? false : Boolean(value.official_client_only),
      preset: value.preset,
      thresholds: {
        distill_refusal_limit: value.thresholds.distill_refusal_limit,
        distill_window_seconds: value.thresholds.distill_window_seconds,
        deny_ttl_seconds: value.thresholds.deny_ttl_seconds,
        simhash_mode: value.thresholds.simhash_mode,
        simhash_burst_limit: value.thresholds.simhash_burst_limit,
        simhash_burst_rpm: value.thresholds.simhash_burst_rpm,
        simhash_similarity_percent: value.thresholds.simhash_similarity_percent,
        taint_replay_mode: value.thresholds.taint_replay_mode,
        tenant_cap: value.thresholds.tenant_cap,
        max_accounts_per_tenant: value.thresholds.max_accounts_per_tenant ?? 1,
        idle_ttl_seconds: value.thresholds.idle_ttl_seconds ?? 1800,
        reclaim_idle_seconds: value.thresholds.reclaim_idle_seconds ?? 180
      },
      rules: value.rules.map(rule => ({
        rule_id: rule.rule_id,
        name: rule.name,
        category: rule.category,
        mode: rule.mode,
        builtin: rule.builtin,
        match_type: rule.match_type,
        pattern: rule.pattern,
        action_keywords: rule.action_keywords,
        target_keywords: rule.target_keywords,
        max_distance: rule.max_distance,
        description: rule.description
      }))
    })
  )
export function applyPreset(
  draft: PlatformPolicy,
  preset: Exclude<PolicyPreset, 'custom'>, platform: GuardPlatform = 'anthropic'
): PlatformPolicy {
  const next = clonePlatform(draft, platform)
  const [limit, ttl, cap, burst, rpm, similarity] =
    preset === 'lenient'
      ? [5, 900, 2, 100, 50, 92]
      : preset === 'balanced'
        ? [3, 1800, 2, 60, 30, 90]
        : [2, 3600, 1, 30, 15, 85]
  if (platform !== 'anthropic') {
    const [limit, ttl, cap, burst, rpm, similarity] = preset === 'lenient' ? [10,900,3,200,100,95] : preset === 'balanced' ? [5,1800,2,120,60,92] : [3,3600,1,80,40,90]
    next.preset = preset
    next.rules = presetRules(next.rules, platform, preset)
    Object.assign(next.thresholds, {
      max_accounts_per_tenant: 1,
      idle_ttl_seconds: 1800,
      reclaim_idle_seconds: 180,
      distill_refusal_limit: limit,
      distill_window_seconds: 600,
      deny_ttl_seconds: ttl,
      tenant_cap: cap,
      simhash_burst_limit: burst,
      simhash_burst_rpm: rpm,
      simhash_similarity_percent: similarity,
      simhash_mode: preset === 'strict' ? 'observe' : 'off',
      taint_replay_mode: preset === 'strict' ? 'observe' : 'off'
    })
    return next
  }
  next.preset = preset
  Object.assign(next.thresholds, {
    max_accounts_per_tenant: 1,
    idle_ttl_seconds: 1800,
    reclaim_idle_seconds: 180,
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
  next.rules = presetRules(next.rules, platform, preset)
  return next
}
export function importPlatformPack(
  text: string,
  draft: PlatformPolicy,
  observe: boolean,
  platform: GuardPlatform = 'anthropic'
): PlatformPolicy {
  const pack = JSON.parse(text)
  if (
    !pack ||
    typeof pack !== 'object' ||
    Array.isArray(pack) ||
    (pack.schema && pack.schema !== 'sub2api.guard.policy_pack.v1') ||
    (!pack.rules && !pack.thresholds && pack.official_client_only === undefined)
  )
    throw new Error('invalid_pack')
  if (pack.official_client_only !== undefined && typeof pack.official_client_only !== 'boolean')
    throw new Error('invalid_pack')
  const next = clonePlatform(draft, platform)
  if (pack.official_client_only !== undefined) {
    next.official_client_only =
      platform && platform !== 'antigravity' ? false : pack.official_client_only
  }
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
  if (!validLeaseDurations(next.thresholds)) throw new Error('invalid_lease_durations')
  if (pack.rules || pack.thresholds) next.preset = 'custom'
  return next
}

export const GUARD_PLATFORMS: GuardPlatform[] = ['anthropic', 'openai', 'antigravity']
export const cloneDraft = (value: PolicyDraft): PolicyDraft => ({
  enabled: value.enabled ?? true,
  trust_all_api_keys: value.trust_all_api_keys ?? true,
  trusted_api_key_ids: normalizeTrustedKeyIDs(value.trusted_api_key_ids ?? []),
  platforms: Object.fromEntries(GUARD_PLATFORMS.map(platform => [platform, clonePlatform(value.platforms[platform], platform)])) as PolicyDraft['platforms']
})
export function normalizeTrustedKeyIDs(ids: unknown): number[] {
  if (!Array.isArray(ids) || !ids.every(id => Number.isSafeInteger(id) && id > 0)) throw new Error('invalid_trusted_key_ids')
  return [...new Set<number>(ids)].sort((a, b) => a - b)
}
export function parseTrustedKeyIDs(value: string): number[] {
  if (!value.trim()) return []
  const parts = value.split(',').map(s => s.trim())
  if (parts.some(s => !/^[1-9]\d*$/.test(s))) throw new Error('invalid_trusted_key_ids')
  return normalizeTrustedKeyIDs(parts.map(Number))
}
export function validLeaseDurations(t: PlatformPolicy['thresholds']): boolean {
  return Number.isInteger(t.max_accounts_per_tenant) && t.max_accounts_per_tenant >= 1 && t.max_accounts_per_tenant <= 100 && Number.isInteger(t.idle_ttl_seconds) && t.idle_ttl_seconds >= 60 && t.idle_ttl_seconds <= 86400 &&
    Number.isInteger(t.reclaim_idle_seconds) && t.reclaim_idle_seconds >= 30 && t.reclaim_idle_seconds <= t.idle_ttl_seconds
}
export function validActiveLeases(draft: PolicyDraft): boolean {
  return GUARD_PLATFORMS.every(p => {
    const t = draft.platforms[p].thresholds
    return Number.isInteger(t.max_accounts_per_tenant) &&
      t.max_accounts_per_tenant >= 1 && t.max_accounts_per_tenant <= 100 &&
      (!draft.enabled || !draft.platforms[p].enabled || validLeaseDurations(t))
  })
}
// Only bypass the validation gate for a shutdown; never sneak changes into an enabled platform.
export function canSaveShutdown(draft: PolicyDraft, saved: PolicyDraft): boolean {
  if (draft.trust_all_api_keys !== saved.trust_all_api_keys ||
    JSON.stringify(draft.trusted_api_key_ids) !== JSON.stringify(saved.trusted_api_key_ids)) return false
  if (GUARD_PLATFORMS.some(p =>
    Boolean(draft.platforms[p].official_client_only) !== Boolean(saved.platforms[p].official_client_only) ||
    draft.platforms[p].exclusive_lease !== saved.platforms[p].exclusive_lease)) return false
  if (!draft.enabled) return Boolean(saved.enabled)
  if (!saved.enabled) return false
  return GUARD_PLATFORMS.some(p => saved.platforms[p].enabled && !draft.platforms[p].enabled) &&
    GUARD_PLATFORMS.every(p => (saved.platforms[p].enabled && !draft.platforms[p].enabled) ||
      JSON.stringify(clonePlatform(draft.platforms[p], p)) === JSON.stringify(clonePlatform(saved.platforms[p], p)))
}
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
    if (
      !part.rules &&
      !part.thresholds &&
      !part.preset &&
      part.enabled === undefined &&
      part.exclusive_lease === undefined &&
      part.official_client_only === undefined
    )
      throw new Error('invalid_pack')
    if (part.enabled !== undefined && typeof part.enabled !== 'boolean') throw new Error('invalid_pack')
    if (part.exclusive_lease !== undefined && typeof part.exclusive_lease !== 'boolean') throw new Error('invalid_pack')
    if (part.official_client_only !== undefined && typeof part.official_client_only !== 'boolean') throw new Error('invalid_pack')
    const result =
      part.rules || part.thresholds || part.official_client_only !== undefined
        ? importPlatformPack(JSON.stringify(part), base, observe, platform)
        : clonePlatform(base, platform)
    if (part.enabled !== undefined) result.enabled = part.enabled as boolean
    if (part.exclusive_lease !== undefined) result.exclusive_lease = part.exclusive_lease as boolean
    return result
  }
  if (pack.platforms) {
    if (pack.trust_all_api_keys !== undefined && typeof pack.trust_all_api_keys !== 'boolean') throw new Error('invalid_pack')
    next.trust_all_api_keys = pack.trust_all_api_keys ?? true
    next.trusted_api_key_ids = normalizeTrustedKeyIDs(pack.trusted_api_key_ids ?? [])
    if (pack.enabled !== undefined) {
      if (typeof pack.enabled !== 'boolean') throw new Error('invalid_pack')
      next.enabled = pack.enabled
    }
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

function presetRules(existing: PolicyRule[], platform: GuardPlatform, preset: PolicyPreset): PolicyRule[] {
 const rules = JSON.parse(JSON.stringify(builtinDefinitions)) as PolicyRule[]
 if (platform === 'anthropic' && preset !== 'lenient') rules[0].mode = 'block'
 return [...rules, ...existing.filter(rule => !rule.builtin && !rules.some(seed => seed.rule_id === rule.rule_id))]
}
