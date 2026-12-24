import definitions from '../../../../../backend/internal/guard/testdata/builtin_rules.json'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import Select from '@/components/common/Select.vue'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import en from '@/i18n/locales/en/admin/guard'
import Panel from '../components/PolicyCenterPanel.vue'
import { applyPreset, importPlatformPack, importPolicyPack, cloneDraft, canSaveShutdown, validLeaseDurations, validActiveLeases, parseTrustedKeyIDs } from '../policyModel'
import type { PolicyDocument, PlatformPolicy, PolicyRule, PolicyValidationResult } from '../policyTypes'
vi.mock('../analyzerApi', () => ({analyzerAPI: {get: vi.fn().mockRejectedValue(new Error('unconfigured')), candidates: vi.fn(), jobs: vi.fn()}}))
const api = vi.hoisted(() => ({
  getPolicy: vi.fn(),
  validate: vi.fn(),
  save: vi.fn(),
  exportSamples: vi.fn()
}))
vi.mock('../policyApi', () => ({ policyAPI: api }))
const rule = (builtin = true): PolicyRule => builtin ? ({...definitions[0], mode:"block"} as PolicyRule) : ({
  rule_id: builtin ? 'hidden_reasoning_extraction_v1' : 'custom',
  name: 'Extraction',
  category: 'reasoning_extraction',
  mode: 'block',
  builtin,
  match_type: 'keyword_pair',
  pattern: '',
  action_keywords: ['extract'],
  target_keywords: ['reasoning'],
  max_distance: 80,
  description: ''
})
function platformPolicy(): PlatformPolicy {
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
      max_accounts_per_tenant: 1, tenant_cap: 2,
      idle_ttl_seconds: 1800,
      reclaim_idle_seconds: 180
    },
    rules: [rule()]
  }
}
function policy(): PolicyDocument { return {trust_all_api_keys:true,trusted_api_key_ids:[],enabled:true,version:3, updated_at:'now', updated_by:'admin', benign_corpus_count:30, platforms:{anthropic:platformPolicy(),openai:applyPreset(platformPolicy(),'balanced','openai'),antigravity:applyPreset(platformPolicy(),'balanced','antigravity')}} }
function valid(): PolicyValidationResult {
  return {
    valid: true,
    can_activate_block: true,
    errors: [],
    benign_conflicts: [],
    recent_backtest: { platform: 'anthropic', scanned_events: 100, matched_events: 4, by_rule: [] },
    sample_results: []
  }
}
let wrapper: VueWrapper | undefined
beforeEach(() => {
  vi.resetAllMocks()
  api.getPolicy.mockResolvedValue(policy())
  api.validate.mockResolvedValue(valid())
  api.save.mockResolvedValue({ ...policy(), version: 4 })
})
afterEach(() => {
  wrapper?.unmount()
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})
async function render(sample = '') {
  wrapper = mount(Panel, {
    props: { sample },
    attachTo: document.body,
    global: {
      plugins: [
        createI18n({
          legacy: false,
          locale: 'en',
          messages: { en: { admin: en } }
        })
      ]
    }
  })
  await flushPromises()
  return wrapper
}
async function click(w: VueWrapper, label: string) {
  await w
    .findAll('button')
    .find((b) => b.text() === label)!
    .trigger('click')
  await flushPromises()
}
async function choosePreset(w: VueWrapper, label: string) {
  await w.get('[data-test="preset-select"] button').trigger('click')
  const option = [...document.querySelectorAll<HTMLElement>('[role="option"]')].find(option => option.textContent?.trim() === label)
  expect(option, `preset ${label}`).toBeTruthy()
  option!.click()
  await flushPromises()
}
it('applies all preset refusal and concurrency limits without changing source', () => {
  const source = platformPolicy()
  for (const [name, limit, ttl, cap] of [
    ['lenient', 5, 900, 2],
    ['balanced', 3, 1800, 2],
    ['strict', 2, 3600, 1]
  ] as const) {
    const next = applyPreset(source, name)
    expect(next.thresholds).toMatchObject({
      distill_refusal_limit: limit,
      deny_ttl_seconds: ttl,
      max_accounts_per_tenant: 1, tenant_cap: cap,
      distill_window_seconds: 600
    })
    expect(next.rules[0]!.mode).toBe(name === 'lenient' ? 'observe' : 'block')
  }
  expect(source.rules[0]!.mode).toBe('block')
})
it('imports safely into draft and refuses malformed packs or builtin overrides', () => {
  const text = JSON.stringify({
    schema: 'sub2api.guard.policy_pack.v1',
    rules: [rule(false)]
  })
  expect(importPolicyPack(text, policy(), true).platforms.anthropic.rules[1]).toMatchObject({
    mode: 'observe',
    builtin: false
  })
  expect(importPolicyPack(text, policy(), false).platforms.anthropic.rules[1]!.mode).toBe('block')
  for (const pack of [
    'null',
    '[]',
    '{}',
    JSON.stringify({ rules: [{...rule(), pattern:"changed builtin"}] }),
    JSON.stringify({ rules: [{ rule_id: 'broken' }] }),
    JSON.stringify({ thresholds: { tenant_cap: 'oops' } })
  ])
    expect(() => importPolicyPack(pack, policy(), true)).toThrow()
})
it('requires validation and reason, sends current version, invalidates after editing', async () => {
  const w = await render('sample one\nsample two')
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue(' reviewed ')
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  expect(api.validate).toHaveBeenCalledWith(
    expect.objectContaining({ test_samples: ['sample one', 'sample two'] })
  )
  expect(w.text()).toContain('No conflicts across 30 benign samples')
  await w.get('[data-test="save"]').trigger('click')
  await flushPromises()
  expect(api.save).toHaveBeenCalledWith(
    expect.objectContaining({
      reason: 'reviewed',
      expected_version: 3,
      force_observe_on_import: false
    })
  )
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  await choosePreset(w, 'Strict')
  expect(w.find('[data-test="validation"]').exists()).toBe(false)
})
it('blocks activation on benign conflicts and displays samples as text', async () => {
  api.validate.mockResolvedValue({
    ...valid(),
    can_activate_block: false,
    benign_conflicts: [
      {
        platform: 'anthropic', rule_id: 'builtin',
        rule_name: 'Extraction',
        mode: 'block',
        sample: '<script>normal code</script>'
      }
    ]
  })
  const w = await render()
  await w.get('[aria-label="Tenant concurrency limit"]').setValue(3)
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('reviewed')
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain('Benign conflicts found')
  expect(w.get('[data-test="unsaved-changes"]').text()).not.toContain('Validation passed')
  expect(w.text()).toContain('<script>normal code</script>')
  expect(w.find('script').exists()).toBe(false)
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
})
it('imports with observe checked, validates and saves using force_observe_on_import', async () => {
  const w = await render()
  await click(w, 'Import AI rule pack JSON')
  expect(w.get('[role="dialog"] input[type="checkbox"]').element).toHaveProperty('checked', true)
  await w.get('[aria-label="Rule pack JSON"]').setValue(JSON.stringify({ rules: [rule(false)] }))
  await click(w, 'Import into draft')
  expect(w.find('[role="dialog"]').exists()).toBe(false)
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('import reviewed')
  await w.get('[data-test="save"]').trigger('click')
  await flushPromises()
  expect(api.save).toHaveBeenCalledWith(
    expect.objectContaining({
      force_observe_on_import: true,
      platforms: expect.objectContaining({anthropic:expect.objectContaining({rules:expect.arrayContaining([expect.objectContaining({rule_id:'custom',mode:'observe'})])})})
    })
  )
})
it('adds keyword blocks with 80 distance; builtin rules cannot be deleted', async () => {
  const w = await render()
  expect(w.findAll('button').some((b) => b.text() === 'Delete')).toBe(false)
  await w.get('[data-test="add-rule"]').trigger('click')
  expect(w.get('[aria-label="Match type"]').element).toHaveProperty('value', 'keyword_pair')
  expect(w.get('[aria-label="Maximum keyword distance"]').element).toHaveProperty('value', '80')
  await w.get('[aria-label="Rule name"]').setValue('Custom blocks')
  await w.get('[aria-label="Action keywords (comma separated)"]').setValue('extract, reveal')
  await w.get('[aria-label="Target keywords (comma separated)"]').setValue('reasoning')
  await w.get('form').trigger('submit')
  await flushPromises()
  expect(w.text()).toContain('Custom blocks')
  expect(w.get('[data-test="preset-select"] button').text()).toBe('Custom')
  await click(w, 'Delete')
  expect(w.text()).not.toContain('Custom blocks')
})
it('409 prevents repeated writes until reload; 400 displays backend validation text', async () => {
  const w = await render()
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('reviewed')
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  api.save.mockRejectedValue({ status: 400, message: 'Invalid rule syntax' })
  await w.get('[data-test="save"]').trigger('click')
  await flushPromises()
  expect(w.text()).toContain('Invalid rule syntax')
  api.save.mockRejectedValue({ status: 409 })
  await w.get('[data-test="save"]').trigger('click')
  await flushPromises()
  expect(w.text()).toContain('Policy version changed')
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
  const dock = w.get('[data-test="unsaved-changes"]')
  expect(dock.text()).toContain('Policy version changed')
  expect(dock.get('[data-test="review-save"]').text()).toBe('Reload policy (discard draft)')
  for (const name of ['global-switch', 'trust-all-keys', 'platform-switch']) {
    expect(w.get(`[data-test="${name}"]`).attributes('disabled')).toBeDefined()
  }
  expect(w.get('[data-test="preset-select"] button').attributes('disabled')).toBeDefined()
  expect(w.get('#guard-policy-save-section').element.closest('fieldset')?.disabled).toBe(true)
  expect(w.findAll('[role="tab"]').every(tab => tab.attributes('disabled') === undefined)).toBe(true)
  await w.get('[data-test="platform-openai"]').trigger('click')
  expect(w.get('[data-test="platform-openai"]').attributes('aria-selected')).toBe('true')
  expect(w.get('[data-test="platform-switch"]').attributes('disabled')).toBeDefined()
  await dock.get('[data-test="review-save"]').trigger('click')
  await flushPromises()
  expect(api.getPolicy).toHaveBeenCalledTimes(2)
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
})
it('exports bundle as JSON and copies AI instructions with redacted data', async () => {
  const data = {
    schema: 'sub2api.guard.tuning_bundle.v1',
    ai_tuning_prompt: 'Tune safely',
    summary: { exported_samples: 2 }
  }
  api.exportSamples.mockResolvedValue(data)
  vi.stubGlobal('URL', {
    createObjectURL: vi.fn(() => 'blob:test'),
    revokeObjectURL: vi.fn()
  })
  const writeText = vi.fn().mockResolvedValue(undefined)
  Object.defineProperty(navigator, 'clipboard', {
    value: { writeText },
    configurable: true
  })
  const anchor = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  const w = await render()
  await click(w, 'Export redacted samples for AI tuning')
  expect(anchor).toHaveBeenCalled()
  await click(w, 'Copy AI instructions and samples')
  expect(writeText).toHaveBeenCalledWith(expect.stringContaining('Tune safely'))
  const revoke = URL.revokeObjectURL
  w.unmount()
  wrapper = undefined
  expect(revoke).toHaveBeenCalledWith('blob:test')
  vi.unstubAllGlobals()
})

it('loads an uploaded pack, rejects invalid JSON, and closes import with Escape', async () => {
  const w = await render()
  await click(w, 'Import AI rule pack JSON')
  const input = w.get('input[type="file"]')
  Object.defineProperty(input.element, 'files', {
    value: [{ size: 100, text: async () => JSON.stringify({ rules: [rule(false)] }) }],
    configurable: true
  })
  await input.trigger('change')
  await flushPromises()
  expect(w.get('textarea[aria-label="Rule pack JSON"]').element).toHaveProperty(
    'value',
    expect.stringContaining('custom')
  )
  await w.get('textarea[aria-label="Rule pack JSON"]').setValue('{bad json')
  await click(w, 'Import into draft')
  expect(w.text()).toContain('Invalid import')
  await w.get('[role="dialog"]').trigger('keydown', { key: 'Escape' })
  expect(w.find('[role="dialog"]').exists()).toBe(false)
})
it('updates sandbox text from evidence and supports advanced regex drafts', async () => {
  const w = await render()
  await w.setProps({ sample: 'redacted evidence' })
  expect(w.get('[aria-label="Test samples (one per line)"]').element).toHaveProperty(
    'value',
    'redacted evidence'
  )
  await w.get('[data-test="add-rule"]').trigger('click')
  await w.get('[aria-label="Rule name"]').setValue('Regex rule')
  await w.get('[aria-label="Match type"]').setValue('regex')
  await w.get('[aria-label="Regular expression"]').setValue('safe.*pattern')
  await w.get('form').trigger('submit')
  await flushPromises()
  expect(w.text()).toContain('Regex rule')
})

it('preserves independent platform drafts and sample buffers on switching', async () => {
 const w = await render('Claude sample')
 await choosePreset(w, 'Strict')
 await w.get('[data-test="platform-openai"]').trigger('click')
 expect(w.text()).toContain('Local text and burst blocking are off by default')
 await choosePreset(w, 'Lenient')
 await w.get('[aria-label="Test samples (one per line)"]').setValue('Codex sample')
 await w.get('[data-test="platform-anthropic"]').trigger('click')
 expect(w.get('[data-test="preset-select"] button').text()).toBe('Strict')
 expect(w.get('[aria-label="Test samples (one per line)"]').element).toHaveProperty('value','Claude sample')
 await w.get('[data-test="platform-openai"]').trigger('click')
 expect(w.get('[data-test="preset-select"] button').text()).toBe('Lenient')
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 expect(api.validate).toHaveBeenCalledWith(expect.objectContaining({platform:'openai',test_samples:['Codex sample'],platforms:expect.objectContaining({anthropic:expect.objectContaining({preset:'strict'}),openai:expect.objectContaining({preset:'lenient'})})}))
})
it('uses all platform preset numbers and curated rules exactly', () => {
 for (const platform of ['openai','antigravity'] as const) {
  for (const [preset,limit,ttl,mode,burst,rpm,similarity,cap] of [['lenient',10,900,'off',200,100,95,3],['balanced',5,1800,'off',120,60,92,2],['strict',3,3600,'observe',80,40,90,1]] as const) {
   expect(applyPreset(platformPolicy(),preset,platform)).toEqual({preset,enabled:true,exclusive_lease:true,official_client_only:false,rules:definitions,thresholds:{max_accounts_per_tenant:1,idle_ttl_seconds:1800,reclaim_idle_seconds:180,distill_refusal_limit:limit,distill_window_seconds:600,deny_ttl_seconds:ttl,simhash_mode:mode,simhash_burst_limit:burst,simhash_burst_rpm:rpm,simhash_similarity_percent:similarity,taint_replay_mode:mode,tenant_cap:cap}})
  }
 }
})
it('imports a full platform pack or selected platform only without changing neighbours', () => {
 const source = policy()
 const single = importPolicyPack(JSON.stringify({platform:'openai',thresholds:{tenant_cap:3}}),source,true,'openai')
 expect(single.platforms.openai.thresholds.tenant_cap).toBe(3)
 expect(single.platforms.anthropic).toEqual(source.platforms.anthropic)
 const full = importPolicyPack(JSON.stringify({schema:'sub2api.guard.policy_pack.v1',platforms:{openai:{rules:[rule(false)]},antigravity:{thresholds:{tenant_cap:1}}}}),source,true)
 expect(full.platforms.openai.rules[0]!.mode).toBe('observe')
 expect(full.platforms.antigravity.thresholds.tenant_cap).toBe(1)
 expect(()=>importPolicyPack(JSON.stringify({platform:'openai',rules:[]}),source,true,'anthropic')).toThrow()
})
it('selects the evidence platform before filling its sandbox, and exports selected or all', async () => {
 const w = await render()
 await w.setProps({samplePlatform:'antigravity',sample:'Google evidence'})
 expect(w.get('[data-test="platform-antigravity"]').attributes('aria-selected')).toBe('true')
 expect(w.get('[aria-label="Test samples (one per line)"]').element).toHaveProperty('value','Google evidence')
 api.exportSamples.mockRejectedValue(new Error('offline'))
 await click(w,'Export redacted samples for AI tuning')
 expect(api.exportSamples).toHaveBeenLastCalledWith(14,100,'antigravity')
 await w.get('[data-test="export-all"]').setValue(true)
 await click(w,'Export redacted samples for AI tuning')
 expect(api.exportSamples).toHaveBeenLastCalledWith(14,100,'')
})

it('accepts preset-only imports and unchanged builtin definitions in full packs', () => {
 const source=policy()
 expect(importPolicyPack(JSON.stringify({preset:'strict'}),source,true,'openai').platforms.openai.thresholds.simhash_mode).toBe('observe')
 const full = importPolicyPack(JSON.stringify({schema:'sub2api.guard.policy_pack.v1',platforms:source.platforms}),source,true)
 expect(full.platforms.anthropic.rules[0]!.pattern).toBe(source.platforms.anthropic.rules[0]!.pattern)
})

it('defaults missing legacy switches and lease durations without losing explicit false', () => {
 const legacy = JSON.parse(JSON.stringify(policy()))
 delete legacy.enabled
 for (const p of Object.values(legacy.platforms) as {enabled?: boolean; thresholds: {idle_ttl_seconds?: number; reclaim_idle_seconds?: number}}[]) {
  delete p.enabled; delete p.thresholds.idle_ttl_seconds; delete p.thresholds.reclaim_idle_seconds
 }
 const draft=cloneDraft(legacy)
 expect(draft.enabled).toBe(true)
 for (const p of Object.values(draft.platforms)) expect(p).toMatchObject({enabled:true,thresholds:{max_accounts_per_tenant:1,idle_ttl_seconds:1800,reclaim_idle_seconds:180}})
 draft.enabled=false; draft.platforms.openai.enabled=false
 expect(cloneDraft(draft)).toEqual(draft)
})
it.each(['anthropic','openai','antigravity'] as const)('includes lease defaults in every %s preset without re-enabling a disabled platform', platform => {
 const source=platformPolicy(); source.enabled=false
 for (const preset of ['lenient','balanced','strict'] as const) expect(applyPreset(source,preset,platform)).toMatchObject({enabled:false,thresholds:{max_accounts_per_tenant:1,idle_ttl_seconds:1800,reclaim_idle_seconds:180}})
})
it('saves global shutdown directly with a reason even after benign conflicts', async () => {
 api.validate.mockResolvedValue({...valid(), can_activate_block:false,benign_conflicts:[{platform:'anthropic',rule_id:'x',rule_name:'x',mode:'block',sample:'benign'}]})
 const w=await render()
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 await w.get('[data-test="global-switch"]').trigger('click')
 expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
 await w.get('[data-test="quick-reason"]').trigger('click')
 expect(w.get('[data-test="save"]').attributes('disabled')).toBeUndefined()
 await w.get('[data-test="save"]').trigger('click'); await flushPromises()
 expect(api.save).toHaveBeenCalledWith(expect.objectContaining({enabled:false,reason:expect.any(String)}))
 expect(w.emitted('policy')).toHaveLength(2)
})
it('disables only Codex and saves without validation while preserving other platform flags', async () => {
 const w=await render()
 await w.get('[data-test="platform-openai"]').trigger('click')
 await w.get('[data-test="platform-switch"]').trigger('click')
 expect(w.get('[data-test="platform-openai"]').text()).toContain('Off · original passthrough')
 await w.get('[data-test="quick-reason"]').trigger('click')
 await w.get('[data-test="save"]').trigger('click'); await flushPromises()
 expect(api.validate).not.toHaveBeenCalled()
 expect(api.save).toHaveBeenCalledWith(expect.objectContaining({enabled:true,platforms:expect.objectContaining({anthropic:expect.objectContaining({enabled:true}),openai:expect.objectContaining({enabled:false}),antigravity:expect.objectContaining({enabled:true})})}))
})
it('does not let a disabled neighbour bypass validation for new active policy changes or re-enabling', () => {
 const source=cloneDraft(policy()), draft=cloneDraft(policy()); draft.platforms.openai.enabled=false
 expect(canSaveShutdown(draft,source)).toBe(true)
 draft.platforms.anthropic.thresholds.tenant_cap=1
 expect(canSaveShutdown(draft,source)).toBe(false)
 source.enabled=false
 expect(canSaveShutdown(draft,source)).toBe(false)
})
it('requires validation again after re-enabling global Guard', async () => {
 const w=await render()
 await w.get('[data-test="global-switch"]').trigger('click')
 await w.get('[data-test="quick-reason"]').trigger('click')
 await w.get('[data-test="global-switch"]').trigger('click')
 expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
})
it('rejects invalid lease values and imports, accepts boundaries and explicit shutdown packs', () => {
 const t=platformPolicy().thresholds
 for (const [idle,reclaim] of [[60,30],[86400,86400],[1800,180]]) expect(validLeaseDurations({...t,idle_ttl_seconds:idle,reclaim_idle_seconds:reclaim})).toBe(true)
 for (const [idle,reclaim] of [[59,30],[86401,180],[60,61],[1800,29],[1800.5,30],[1800,30.5]]) {
  expect(validLeaseDurations({...t,idle_ttl_seconds:idle,reclaim_idle_seconds:reclaim})).toBe(false)
  expect(()=>importPolicyPack(JSON.stringify({thresholds:{max_accounts_per_tenant:1,idle_ttl_seconds:idle,reclaim_idle_seconds:reclaim}}),policy(),true)).toThrow()
 }
 const imported=importPolicyPack(JSON.stringify({schema:'sub2api.guard.policy_pack.v1',enabled:false,platforms:{openai:{enabled:false,thresholds:{max_accounts_per_tenant:1,idle_ttl_seconds:900,reclaim_idle_seconds:90}}}}),policy(),true)
 expect(imported).toMatchObject({enabled:false,platforms:{openai:{enabled:false,thresholds:{max_accounts_per_tenant:1,idle_ttl_seconds:900,reclaim_idle_seconds:90}},anthropic:{enabled:true}}})
 expect(importPolicyPack(JSON.stringify({enabled:false}),policy(),true,'antigravity').platforms.antigravity.enabled).toBe(false)
 expect(()=>importPolicyPack(JSON.stringify({enabled:'false'}),policy(),true)).toThrow()
})
it('checks active platform duration bounds before validation or save', async () => {
 const w=await render()
 const accounts=w.get('[aria-label="Maximum accounts per tenant"]')
 await accounts.setValue(101)
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 expect(api.validate).not.toHaveBeenCalled()
 await accounts.setValue(2)
 const input=w.get('[aria-label="Idle sticky lease (seconds, default 1800 = 30 minutes)"]')
 await input.setValue(59)
 expect(w.text()).toContain('Check every enabled platform')
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 expect(api.validate).not.toHaveBeenCalled()
 await input.setValue(600)
 await w.get('[aria-label="Full pool protection (seconds, default 180 = 3 minutes)"]').setValue(601)
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 expect(api.validate).not.toHaveBeenCalled()
 await w.get('[aria-label="Full pool protection (seconds, default 180 = 3 minutes)"]').setValue(60)
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 expect(api.validate).toHaveBeenCalledWith(expect.objectContaining({enabled:true,platforms:expect.objectContaining({anthropic:expect.objectContaining({enabled:true,thresholds:expect.objectContaining({max_accounts_per_tenant:2,idle_ttl_seconds:600,reclaim_idle_seconds:60})})})}))
})

it('defaults legacy and imported trust fields and rejects invalid key IDs', () => {
 const legacy = policy() as Partial<PolicyDocument>
 delete legacy.trust_all_api_keys
 delete legacy.trusted_api_key_ids
 expect(cloneDraft(legacy as PolicyDocument)).toMatchObject({trust_all_api_keys:true,trusted_api_key_ids:[]})
 expect(parseTrustedKeyIDs('5, 1, 5')).toEqual([1,5])
 expect(parseTrustedKeyIDs('')).toEqual([])
 for (const value of ['0','-1','1.5','1,,2','foo','9007199254740992']) expect(() => parseTrustedKeyIDs(value)).toThrow()
 const draft=policy();draft.trust_all_api_keys=false;draft.trusted_api_key_ids=[7]
 expect(importPolicyPack(JSON.stringify({platforms:{openai:{preset:'strict'}}}),draft,true)).toMatchObject({trust_all_api_keys:true,trusted_api_key_ids:[]})
 expect(importPolicyPack(JSON.stringify({platforms:{openai:{preset:'strict'}},trust_all_api_keys:false,trusted_api_key_ids:[9,2,9]}),draft,true)).toMatchObject({trust_all_api_keys:false,trusted_api_key_ids:[2,9]})
 expect(importPolicyPack(JSON.stringify({preset:'strict'}),draft,true)).toMatchObject({trust_all_api_keys:false,trusted_api_key_ids:[7]})
 for (const ids of [[0],[-1],['1'],[1.5]]) expect(() => importPolicyPack(JSON.stringify({platforms:{openai:{preset:'strict'}},trusted_api_key_ids:ids}),draft,true)).toThrow()
})
it('switches tenant trust modes, validates IDs and sends hot policy payloads', async () => {
 const w=await render()
 expect(w.get('[data-test="trust-all-keys"]').attributes('aria-checked')).toBe('true')
 expect(w.find('[data-test="trusted-key-ids"]').exists()).toBe(false)
 await w.get('[data-test="trust-all-keys"]').trigger('click')
 await w.get('[data-test="trusted-key-ids"]').setValue('5, 1, 5')
 await flushPromises()
 await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('trusted gateway review')
 await click(w,'Validate and run sandbox')
 expect(api.validate).toHaveBeenLastCalledWith(expect.objectContaining({trust_all_api_keys:false,trusted_api_key_ids:[1,5]}))
 await w.get('[data-test="save"]').trigger('click');await flushPromises()
 expect(api.save).toHaveBeenLastCalledWith(expect.objectContaining({trust_all_api_keys:false,trusted_api_key_ids:[1,5]}))
 await w.get('[data-test="trust-all-keys"]').trigger('click')
 await w.get('[data-test="trusted-key-ids"]').setValue('0, 2')
 await w.get('[data-test="global-switch"]').trigger('click')
 await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('emergency shutdown')
 expect(w.get('[data-test="trusted-key-ids"]').attributes('aria-invalid')).toBe('true')
 expect(w.get('[data-test="save"]').attributes()).toHaveProperty('disabled')
 await w.get('[data-test="trust-all-keys"]').trigger('click')
 await flushPromises()
 expect(w.find('#guard-key-ids-error').exists()).toBe(false)
 expect(w.get('[data-test="save"]').attributes()).not.toHaveProperty('disabled')
})

it('defaults legacy max accounts to one and bounds account borrowing', () => {
 const source=policy()
 const legacy=JSON.parse(JSON.stringify(source))
 for(const p of Object.values(legacy.platforms) as {thresholds:{max_accounts_per_tenant?:number}}[]) delete p.thresholds.max_accounts_per_tenant
 const restored=importPolicyPack(JSON.stringify({schema:'sub2api.guard.policy_pack.v1',...legacy}),source,false)
 for(const p of Object.values(restored.platforms)) expect(p.thresholds.max_accounts_per_tenant).toBe(1)
 for(const n of [1,2,3,100]) expect(validLeaseDurations({...source.platforms.antigravity.thresholds,max_accounts_per_tenant:n})).toBe(true)
 for(const n of [0,-1,101,1.5]) expect(validLeaseDurations({...source.platforms.antigravity.thresholds,max_accounts_per_tenant:n})).toBe(false)
})

it('validates account limits even during global or platform shutdown without requiring old rule compilation', () => {
 for (const globalEnabled of [false,true]) {
  for (const platformEnabled of [false,true]) {
   for (const limit of [0,-1,101,1.5,1,100]) {
    const draft=cloneDraft(policy())
    draft.enabled=globalEnabled
    draft.platforms.antigravity.enabled=platformEnabled
    draft.platforms.antigravity.thresholds.max_accounts_per_tenant=limit
    expect(validActiveLeases(draft)).toBe(Number.isInteger(limit) && limit>=1 && limit<=100)
   }
  }
 }
 const saved=cloneDraft(policy()), draft=cloneDraft(policy())
 draft.enabled=false
 draft.platforms.antigravity.rules=[{...rule(false),match_type:'regex',pattern:'['}]
 expect(canSaveShutdown(draft,saved)).toBe(true)
 expect(validActiveLeases(draft)).toBe(true)
})
it('keeps shutdown save disabled for an explicit invalid account limit', async () => {
 const source=policy()
 source.enabled=false
 source.platforms.antigravity.thresholds.max_accounts_per_tenant=0
 api.getPolicy.mockResolvedValue(source)
 const w=await render()
 await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('emergency shutdown')
 expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
 expect(api.save).not.toHaveBeenCalled()
})


it('links platform tabs to the current panel and supports Arrow, Home and End navigation', async () => {
  const w = await render()
  expect(w.get('[role="tablist"]').attributes('aria-label')).toBe('Platform configuration')
  expect(w.findAll('[role="tab"]')).toHaveLength(3)
  for (const tab of w.findAll('[role="tab"]')) expect(document.getElementById(tab.attributes('aria-controls')!)).toBe(w.get('[role="tabpanel"]').element)
  expect(w.findAll('[role="tab"] svg')).toHaveLength(3)
  for (const icon of w.findAll('[role="tab"] svg, [role="tabpanel"] header svg')) expect(icon.attributes('aria-hidden')).toBe('true')
  for (const [from, key, to] of [
    ['anthropic', 'ArrowRight', 'openai'],
    ['openai', 'End', 'antigravity'],
    ['antigravity', 'ArrowRight', 'anthropic'],
    ['anthropic', 'ArrowLeft', 'antigravity'],
    ['antigravity', 'Home', 'anthropic'],
  ]) {
    await w.get(`[data-test="platform-${from}"]`).trigger('keydown', { key })
    await flushPromises()
    const tab = w.get(`[data-test="platform-${to}"]`)
    expect(tab.attributes()).toMatchObject({ 'aria-selected': 'true', tabindex: '0' })
    expect(document.activeElement).toBe(tab.element)
    const panel = w.get('[role="tabpanel"]')
    expect(panel.attributes('id')).toBe(tab.attributes('aria-controls'))
    expect(panel.attributes('aria-labelledby')).toBe(tab.attributes('id'))
    expect(panel.get('header h2').text()).toContain(tab.text().replace('Enabled', '').trim())
    expect(w.findAll('[role="tab"][tabindex="-1"]')).toHaveLength(2)
  }
})
it('shows all thresholds immediately and keeps values when selecting Custom explicitly', async () => {
  const w = await render()
  expect(w.find('[data-test="thresholds"] details').exists()).toBe(false)
  expect(w.get('[data-test="thresholds"]').isVisible()).toBe(true)
  expect(w.get('[data-test="preset-select"] button').text()).toBe('Balanced')
  await choosePreset(w, 'Lenient')
  expect(w.get('[aria-label="Refusal limit"]').element).toHaveProperty('value', '5')
  await choosePreset(w, 'Balanced')
  expect(w.get('[aria-label="Refusal limit"]').element).toHaveProperty('value', '3')
  await choosePreset(w, 'Strict')
  expect(w.get('[aria-label="Refusal limit"]').element).toHaveProperty('value', '2')
  await choosePreset(w, 'Custom')
  expect(w.get('[aria-label="Refusal limit"]').element).toHaveProperty('value', '2')
  expect(w.text()).toContain('Custom keeps your current values')
  await choosePreset(w, 'Balanced')
  await w.get('[aria-label="Maximum accounts per tenant"]').setValue(3)
  expect(w.get('[data-test="preset-select"] button').text()).toBe('Custom')
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  expect(api.validate).toHaveBeenLastCalledWith(expect.objectContaining({
    platforms: expect.objectContaining({ anthropic: expect.objectContaining({
      preset: 'custom', rules: expect.arrayContaining([rule()]), thresholds: expect.objectContaining({max_accounts_per_tenant: 3})
    }) })
  }))
})
it('shows pending, validated and ready states and jumps to the save section without bypassing gates', async () => {
  const w = await render()
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
  await w.get('[data-test="global-switch"]').trigger('click')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(true)
  await w.get('[data-test="global-switch"]').trigger('click')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
  await w.get('[aria-label="Tenant concurrency limit"]').setValue(3)
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain('Validate this draft')
  const section = w.get('#guard-policy-save-section')
  const scroll = vi.fn()
  Object.defineProperty(section.element, 'scrollIntoView', { configurable: true, value: scroll })
  await w.get('[data-test="review-save"]').trigger('click')
  expect(scroll).toHaveBeenCalledWith({ behavior: 'auto', block: 'start' })
  expect(document.activeElement).toBe(section.element)
  expect(api.save).not.toHaveBeenCalled()
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain('Validation passed')
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('ab')
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('reviewed UI changes')
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain('Ready to save and activate')
  let finish!: (document: PolicyDocument) => void
  api.save.mockImplementation(() => new Promise(resolve => { finish = resolve }))
  await w.get('[data-test="save"]').trigger('click')
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain(en.guard.loading)
  expect(w.get('[data-test="unsaved-changes"]').text()).not.toContain('Validation passed')
  finish({...policy(), version: 4})
  await flushPromises()
  expect(api.save).toHaveBeenCalledTimes(1)
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
})
it('disables all three Toggle switches, preset selection and platform navigation during validation', async () => {
  let finish!: (result: PolicyValidationResult) => void
  api.validate.mockImplementation(() => new Promise(resolve => { finish = resolve }))
  const w = await render()
  await w.get('[data-test="validate"]').trigger('click')
  for (const name of ['global-switch', 'trust-all-keys', 'platform-switch']) {
    const toggle = w.get(`[data-test="${name}"]`)
    expect(toggle.element.tagName).toBe('BUTTON')
    expect(toggle.attributes()).toMatchObject({ role: 'switch', 'aria-checked': 'true', disabled: '' })
    await toggle.trigger('click')
    expect(toggle.attributes('aria-checked')).toBe('true')
  }
  expect(w.get('[data-test="preset-select"] button').attributes('disabled')).toBeDefined()
  await w.get('[data-test="platform-anthropic"]').trigger('keydown', { key: 'End' })
  expect(w.get('[data-test="platform-anthropic"]').attributes('aria-selected')).toBe('true')
  finish(valid())
  await flushPromises()
  expect(w.get('[data-test="global-switch"]').attributes('disabled')).toBeUndefined()
  expect(w.findComponent(Select).props('disabled')).toBe(false)
})


it.each(['openai', 'antigravity'] as const)('restores a clean %s draft after reselecting or returning to the saved preset regardless of API key order', async platform => {
  const source = policy()
  // API JSON may order every object's properties differently without changing its policy.
  for (const p of ['anthropic', 'openai', 'antigravity'] as const) {
    const value = source.platforms[p]
    source.platforms[p] = {
      rules: value.rules.map(rule => Object.fromEntries(Object.entries(rule).reverse()) as unknown as PolicyRule),
      thresholds: Object.fromEntries(Object.entries(value.thresholds).reverse()) as unknown as PlatformPolicy['thresholds'],
      preset: value.preset,
      enabled: value.enabled,
      exclusive_lease: value.exclusive_lease,
      official_client_only: value.official_client_only
    }
  }
  api.getPolicy.mockResolvedValue(source)
  const w = await render()
  await w.get(`[data-test="platform-${platform}"]`).trigger('click')
  await choosePreset(w, 'Balanced')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
  await choosePreset(w, 'Strict')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(true)
  await choosePreset(w, 'Balanced')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
  await w.get('[data-test="platform-anthropic"]').trigger('click')
  await w.get('[data-test="platform-switch"]').trigger('click')
  await w.get('[data-test="quick-reason"]').trigger('click')
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeUndefined()
  await w.get('[data-test="save"]').trigger('click')
  await flushPromises()
  expect(api.validate).not.toHaveBeenCalled()
  expect(api.save).toHaveBeenCalledWith(expect.objectContaining({platforms: expect.objectContaining({
    [platform]: expect.objectContaining({preset: 'balanced'}), anthropic: expect.objectContaining({enabled: false})
  })}))
  const draft = cloneDraft(source)
  draft.platforms[platform] = applyPreset(draft.platforms[platform], 'balanced', platform)
  draft.platforms.anthropic.enabled = false
  expect(canSaveShutdown(draft, source)).toBe(true)
  draft.platforms[platform].thresholds.tenant_cap += 1
  expect(canSaveShutdown(draft, source)).toBe(false)
})
it('prioritizes invalid trusted IDs and account limits over shutdown guidance', async () => {
  const w = await render()
  await w.get('[data-test="trust-all-keys"]').trigger('click')
  await w.get('[data-test="trusted-key-ids"]').setValue('0')
  await w.get('[aria-label="Maximum accounts per tenant"]').setValue(101)
  await w.get('[data-test="global-switch"]').trigger('click')
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain(en.guard.policy.trustedKeyIDsInvalid)
  expect(w.get('[data-test="unsaved-changes"]').text()).not.toContain(en.guard.policy.shutdownSaveHint)
  await w.get('[data-test="trusted-key-ids"]').setValue('1')
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain(en.guard.policy.durationInvalid)
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
  await w.get('[aria-label="Maximum accounts per tenant"]').setValue(1)
  expect(w.get('[data-test="unsaved-changes"]').text()).not.toContain(en.guard.policy.shutdownSaveHint)
  expect(w.get('[data-test="save"]').attributes('disabled')).toBeDefined()
  await w.get('[data-test="trusted-key-ids"]').setValue('')
  await w.get('[data-test="trust-all-keys"]').trigger('click')
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain(en.guard.policy.shutdownSaveHint)
  await w.get('[data-test="global-switch"]').trigger('click')
  await w.get('[aria-label="Idle sticky lease (seconds, default 1800 = 30 minutes)"]').setValue(59)
  expect(w.get('[data-test="unsaved-changes"]').text()).toContain(en.guard.policy.durationInvalid)
})
it.each(['editor', 'import'] as const)('disables platform tabs while the %s dialog is open and restores navigation on close', async dialog => {
  const w = await render()
  if (dialog === 'editor') await w.get('[data-test="add-rule"]').trigger('click')
  else await click(w, 'Import AI rule pack JSON')
  expect(w.get('[role="dialog"]').exists()).toBe(true)
  expect(w.findAll('[role="tab"]').every(tab => tab.attributes('disabled') !== undefined)).toBe(true)
  await w.get('[data-test="platform-anthropic"]').trigger('keydown', {key: 'End'})
  expect(w.get('[data-test="platform-anthropic"]').attributes('aria-selected')).toBe('true')
  await w.get('[role="dialog"]').trigger('keydown', {key: 'Escape'})
  expect(w.findAll('[role="tab"]').every(tab => tab.attributes('disabled') === undefined)).toBe(true)
})
it('leaves modified platform navigation keys to the browser', async () => {
  const w = await render()
  for (const modifier of ['altKey', 'ctrlKey', 'metaKey']) {
    const event = new KeyboardEvent('keydown', {key: 'ArrowLeft', [modifier]: true, bubbles: true, cancelable: true})
    w.get('[data-test="platform-anthropic"]').element.dispatchEvent(event)
    await flushPromises()
    expect(event.defaultPrevented).toBe(false)
    expect(w.get('[data-test="platform-anthropic"]').attributes('aria-selected')).toBe('true')
  }
})
it('keeps document validation outside the platform panel and scrolls smoothly without reduced motion', async () => {
  const w = await render()
  const section = w.get('#guard-policy-save-section')
  expect(section.element.closest('[role="tabpanel"]')).toBeNull()
  expect(section.element.closest('fieldset')?.disabled).toBe(false)
  const media = window.matchMedia('(prefers-reduced-motion: reduce)')
  vi.spyOn(window, 'matchMedia').mockReturnValue({...media, matches: false})
  const scroll = vi.fn()
  Object.defineProperty(section.element, 'scrollIntoView', {configurable: true, value: scroll})
  await w.get('[aria-label="Tenant concurrency limit"]').setValue(3)
  await w.get('[data-test="review-save"]').trigger('click')
  expect(scroll).toHaveBeenCalledWith({behavior: 'smooth', block: 'start'})
  expect(document.activeElement).toBe(section.element)
})

it('preserves an unsaved draft after candidate approval and reloads a clean draft', async () => {
  const w = await render()
  await w.setProps({refreshToken: (w.props('refreshToken') ?? 0) + 1})
  await flushPromises()
  expect(api.getPolicy).toHaveBeenCalledTimes(2)
  // Change a threshold through the existing editor rather than discarding the draft.
  const input = w.find('input[type="number"]')
  await input.setValue('900')
  api.getPolicy.mockClear()
  await w.setProps({refreshToken: (w.props('refreshToken') ?? 0) + 1})
  await flushPromises()
  expect(api.getPolicy).not.toHaveBeenCalled()
  expect(w.text()).toContain('Your unsaved policy draft was preserved')
})

it.each(['save', 'reload'] as const)('clears the candidate approval notice after successful %s', async action => {
 const w = await render()
 await w.setProps({refreshToken: (w.props('refreshToken') ?? 0) + 1});await flushPromises()
 expect(w.text()).toContain('The approved rule is live')
 await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('review latest policy')
 await w.get('[data-test="validate"]').trigger('click');await flushPromises()
 if (action === 'reload') api.save.mockRejectedValueOnce({status:409})
 await w.get('[data-test="save"]').trigger('click');await flushPromises()
 if (action === 'reload') await click(w, 'Reload policy (discard draft)')
 expect(w.text()).not.toContain('The approved rule is live')
})

it('keeps AI analysis outside the platform policy editor', async () => {
 const w = await render()
 expect(w.find('[data-test=analyzer-panel]').exists()).toBe(false)
})

it('defaults legacy exclusive lease flags and preserves explicit shared mode across presets and imports', () => {
  const doc = policy()
  const legacy = structuredClone(doc)
  delete (legacy.platforms.openai as Partial<PlatformPolicy>).exclusive_lease
  expect(cloneDraft(legacy).platforms.openai.exclusive_lease).toBe(true)
  const draft = cloneDraft(doc)
  draft.platforms.openai.exclusive_lease = false
  for (const preset of ['lenient', 'balanced', 'strict'] as const) {
    expect(applyPreset(draft.platforms.openai, preset, 'openai').exclusive_lease).toBe(false)
  }
  expect(cloneDraft(draft).platforms.openai.exclusive_lease).toBe(false)
  expect(draft.platforms.antigravity.exclusive_lease).toBe(true)
  expect(canSaveShutdown(draft, cloneDraft(doc))).toBe(false)
  const imported = importPolicyPack(JSON.stringify({platforms: {openai: {exclusive_lease: false}}}), cloneDraft(doc), true)
  expect(imported.platforms.openai.exclusive_lease).toBe(false)
  expect(() => importPolicyPack(JSON.stringify({platforms: {openai: {exclusive_lease: 'false'}}}), cloneDraft(doc), true)).toThrow('invalid_pack')
})

it('shows shared-mode threshold hints and retains the mode through presets without saving', async () => {
  const w = await render()
  await w.get('#guard-platform-tab-openai').trigger('click')
  await w.get('[data-test="exclusive-lease-switch"]').trigger('click')
  expect(w.findAll('[data-test="shared-threshold-hint"]')).toHaveLength(4)
  expect(w.get('[data-test="exclusive-lease-card"]').text()).toContain('Shared concurrency mode')
  expect(api.save).not.toHaveBeenCalled()
  await choosePreset(w, 'Strict')
  expect(w.get('[data-test="exclusive-lease-switch"]').attributes('aria-checked')).toBe('false')
  await w.get('#guard-platform-tab-antigravity').trigger('click')
  expect(w.get('[data-test="exclusive-lease-switch"]').attributes('aria-checked')).toBe('true')
  expect(w.findAll('[data-test="shared-threshold-hint"]')).toHaveLength(0)
})

it('enforces official_client_only model invariants across cloneDraft, presets, shutdown and imports', () => {
  const doc = policy()
  const tainted = structuredClone(doc)
  tainted.platforms.anthropic.official_client_only = true
  tainted.platforms.openai.official_client_only = true
  tainted.platforms.antigravity.official_client_only = true
  const cloned = cloneDraft(tainted)
  expect(cloned.platforms.anthropic.official_client_only).toBe(false)
  expect(cloned.platforms.openai.official_client_only).toBe(false)
  expect(cloned.platforms.antigravity.official_client_only).toBe(true)

  for (const preset of ['lenient', 'balanced', 'strict'] as const) {
    expect(applyPreset(cloned.platforms.antigravity, preset, 'antigravity').official_client_only).toBe(true)
    expect(applyPreset(tainted.platforms.openai, preset, 'openai').official_client_only).toBe(false)
    expect(applyPreset(tainted.platforms.anthropic, preset, 'anthropic').official_client_only).toBe(false)
  }

  const shutdownAttempt = cloneDraft(doc)
  shutdownAttempt.platforms.openai.enabled = false
  shutdownAttempt.platforms.antigravity.official_client_only = true
  expect(canSaveShutdown(shutdownAttempt, cloneDraft(doc))).toBe(false)

  expect(
    importPlatformPack(JSON.stringify({ official_client_only: true }), doc.platforms.antigravity, true, 'antigravity')
      .official_client_only
  ).toBe(true)
  expect(
    importPlatformPack(JSON.stringify({ official_client_only: true }), doc.platforms.openai, true, 'openai')
      .official_client_only
  ).toBe(false)
  expect(
    importPolicyPack(
      JSON.stringify({
        platforms: {
          antigravity: { official_client_only: true },
          openai: { official_client_only: true }
        }
      }),
      doc,
      true
    )
  ).toMatchObject({
    platforms: {
      antigravity: { official_client_only: true },
      openai: { official_client_only: false },
      anthropic: { official_client_only: false }
    }
  })
  expect(() =>
    importPolicyPack(JSON.stringify({ platforms: { antigravity: { official_client_only: 'yes' } } }), doc, true)
  ).toThrow('invalid_pack')
})

it('renders official-client-only card only on Antigravity, preserves toggle across presets, and saves payload', async () => {
  const w = await render()
  expect(w.find('[data-test="official-client-only-card"]').exists()).toBe(false)

  await w.get('#guard-platform-tab-openai').trigger('click')
  expect(w.find('[data-test="official-client-only-card"]').exists()).toBe(false)

  await w.get('#guard-platform-tab-antigravity').trigger('click')
  const card = w.get('[data-test="official-client-only-card"]')
  expect(card.exists()).toBe(true)
  expect(card.text()).toContain('Off: client type unrestricted')
  const gatewayHint = card.get('[data-test="official-client-gateway-hint"]')
  expect(gatewayHint.text()).toContain('"X-Sub2API-Client-UA": "{client_header:User-Agent}"')
  expect(gatewayHint.text()).toContain('"X-Sub2API-Client-Originator": "{client_header:Originator}"')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)

  const toggle = w.get('[data-test="official-client-only-switch"]')
  expect(toggle.attributes('aria-checked')).toBe('false')
  await toggle.trigger('click')
  expect(toggle.attributes('aria-checked')).toBe('true')
  expect(card.text()).toContain('Active: only official AGY Desktop / IDE and AGY CLI allowed')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(true)

  await choosePreset(w, 'Strict')
  expect(w.get('[data-test="official-client-only-switch"]').attributes('aria-checked')).toBe('true')
  await choosePreset(w, 'Balanced')
  expect(w.get('[data-test="official-client-only-switch"]').attributes('aria-checked')).toBe('true')
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(true)

  api.save.mockImplementation(async (payload) => ({ ...policy(), ...payload, version: 4 }))
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('enable official AGY client gate')
  await w.get('[data-test="save"]').trigger('click')
  await flushPromises()

  expect(api.save).toHaveBeenCalledWith(
    expect.objectContaining({
      reason: 'enable official AGY client gate',
      platforms: expect.objectContaining({
        anthropic: expect.objectContaining({ official_client_only: false }),
        openai: expect.objectContaining({ official_client_only: false }),
        antigravity: expect.objectContaining({ official_client_only: true })
      })
    })
  )
  expect(w.find('[data-test="unsaved-changes"]').exists()).toBe(false)
})


it('does not let shutdown bypass changes to client trust, leases or already disabled platforms', () => {
 const saved=cloneDraft(policy())
 saved.platforms.openai.enabled=false
 for (const global of [true,false]) {
  const base=cloneDraft(saved)
  if(global) base.enabled=false
  else base.platforms.antigravity.enabled=false
  expect(canSaveShutdown(base,saved)).toBe(true)
  const trust=cloneDraft(base);trust.trust_all_api_keys=!saved.trust_all_api_keys
  expect(canSaveShutdown(trust,saved)).toBe(false)
  const keys=cloneDraft(base);keys.trusted_api_key_ids=[987]
  expect(canSaveShutdown(keys,saved)).toBe(false)
  for(const platform of ['anthropic','openai','antigravity'] as const) {
   const official=cloneDraft(base);official.platforms[platform].official_client_only=!saved.platforms[platform].official_client_only
   expect(canSaveShutdown(official,saved)).toBe(false)
   const lease=cloneDraft(base);lease.platforms[platform].exclusive_lease=!saved.platforms[platform].exclusive_lease
   expect(canSaveShutdown(lease,saved)).toBe(false)
  }
 }
 const draft=cloneDraft(saved);draft.platforms.antigravity.enabled=false
 draft.platforms.antigravity.rules=[{...rule(false),match_type:'regex',pattern:'['}]
 expect(canSaveShutdown(draft,saved)).toBe(true)
 draft.platforms.openai.thresholds.tenant_cap+=1
 expect(canSaveShutdown(draft,saved)).toBe(false)
})

it('shows official client guard inactive when global or platform guard is off', async () => {
 for(const global of [true,false]) {
  const source=policy();source.platforms.antigravity.official_client_only=true
  if(global) source.enabled=false
  else source.platforms.antigravity.enabled=false
  api.getPolicy.mockResolvedValue(source)
  const w=await render()
  await w.get('#guard-platform-tab-antigravity').trigger('click')
  const status=w.get('[data-test="official-client-only-card"] [role="status"]')
  expect(status.text()).toContain('retained but inactive')
  expect(status.text()).not.toContain('Active: only official')
  w.unmount()
 }
})
