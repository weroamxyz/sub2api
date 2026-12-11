import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import en from '@/i18n/locales/en/admin/guard'
import Panel from '../components/PolicyCenterPanel.vue'
import { applyPreset, importPolicyPack } from '../policyModel'
import type { PolicyDocument, PlatformPolicy, PolicyRule, PolicyValidationResult } from '../policyTypes'
const api = vi.hoisted(() => ({
  getPolicy: vi.fn(),
  validate: vi.fn(),
  save: vi.fn(),
  exportSamples: vi.fn()
}))
vi.mock('../policyApi', () => ({ policyAPI: api }))
const rule = (builtin = true): PolicyRule => ({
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
      tenant_cap: 2
    },
    rules: [rule()]
  }
}
function policy(): PolicyDocument { return {version:3, updated_at:'now', updated_by:'admin', benign_corpus_count:30, platforms:{anthropic:platformPolicy(),openai:applyPreset(platformPolicy(),'balanced','openai'),antigravity:applyPreset(platformPolicy(),'balanced','antigravity')}} }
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
})
async function render(sample = '') {
  wrapper = mount(Panel, {
    props: { sample },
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
      tenant_cap: cap,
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
  await w.get('[data-test="preset-strict"]').trigger('click')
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
  await w.get('[aria-label="Change reason (3–1000 characters)"]').setValue('reviewed')
  await w.get('[data-test="validate"]').trigger('click')
  await flushPromises()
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
  await click(w, 'Reload policy (discard draft)')
  expect(api.getPolicy).toHaveBeenCalledTimes(2)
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
 await w.get('[data-test="preset-strict"]').trigger('click')
 await w.get('[data-test="platform-openai"]').trigger('click')
 expect(w.text()).toContain('Local text and burst blocking are off by default')
 await w.get('[data-test="preset-lenient"]').trigger('click')
 await w.get('[aria-label="Test samples (one per line)"]').setValue('Codex sample')
 await w.get('[data-test="platform-anthropic"]').trigger('click')
 expect(w.get('[data-test="preset-strict"]').attributes('aria-pressed')).toBe('true')
 expect(w.get('[aria-label="Test samples (one per line)"]').element).toHaveProperty('value','Claude sample')
 await w.get('[data-test="platform-openai"]').trigger('click')
 expect(w.get('[data-test="preset-lenient"]').attributes('aria-pressed')).toBe('true')
 await w.get('[data-test="validate"]').trigger('click'); await flushPromises()
 expect(api.validate).toHaveBeenCalledWith(expect.objectContaining({platform:'openai',test_samples:['Codex sample'],platforms:expect.objectContaining({anthropic:expect.objectContaining({preset:'strict'}),openai:expect.objectContaining({preset:'lenient'})})}))
})
it('uses all platform preset numbers exactly and leaves agent preset rules empty', () => {
 for (const platform of ['openai','antigravity'] as const) {
  for (const [preset,limit,ttl,mode,burst,rpm,similarity,cap] of [['lenient',10,900,'off',200,100,95,3],['balanced',5,1800,'off',120,60,92,2],['strict',3,3600,'observe',80,40,90,1]] as const) {
   expect(applyPreset(platformPolicy(),preset,platform)).toEqual({preset,rules:[],thresholds:{distill_refusal_limit:limit,distill_window_seconds:600,deny_ttl_seconds:ttl,simhash_mode:mode,simhash_burst_limit:burst,simhash_burst_rpm:rpm,simhash_similarity_percent:similarity,taint_replay_mode:mode,tenant_cap:cap}})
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
 expect(w.get('[data-test="platform-antigravity"]').attributes('aria-pressed')).toBe('true')
 expect(w.get('[aria-label="Test samples (one per line)"]').element).toHaveProperty('value','Google evidence')
 api.exportSamples.mockRejectedValue(new Error('offline'))
 await click(w,'Export redacted samples for AI tuning')
 expect(api.exportSamples).toHaveBeenLastCalledWith(14,100,'antigravity')
 await w.get('input[type="checkbox"]').setValue(true)
 await click(w,'Export redacted samples for AI tuning')
 expect(api.exportSamples).toHaveBeenLastCalledWith(14,100,'')
})

it('accepts preset-only imports and unchanged builtin definitions in full packs', () => {
 const source=policy()
 expect(importPolicyPack(JSON.stringify({preset:'strict'}),source,true,'openai').platforms.openai.thresholds.simhash_mode).toBe('observe')
 const full = importPolicyPack(JSON.stringify({schema:'sub2api.guard.policy_pack.v1',platforms:source.platforms}),source,true)
 expect(full.platforms.anthropic.rules[0]!.pattern).toBe(source.platforms.anthropic.rules[0]!.pattern)
})
