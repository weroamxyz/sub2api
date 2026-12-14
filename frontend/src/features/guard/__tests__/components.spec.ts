import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import en from '@/i18n/locales/en/admin/guard'
import OverviewCards from '../components/OverviewCards.vue'
import TriggerFilters from '../components/TriggerFilters.vue'
import TriggerTable from '../components/TriggerTable.vue'
import RuntimeGovernancePanel from '../components/RuntimeGovernancePanel.vue'
import TriggerDetailDrawer from '../components/TriggerDetailDrawer.vue'
import GovernanceActionDialog from '../components/GovernanceActionDialog.vue'
import { emptyFilters } from '../viewModel'
import { detail, event, evidence, overview, runtime } from './fixtures'
const api = vi.hoisted(() => ({
  getEvent: vi.fn(),
  getEvidence: vi.fn(),
  getRuntime: vi.fn(),
  listFingerprints: vi.fn(),
  applyGovernanceAction: vi.fn(),
}))
vi.mock('../api', () => ({ guardAPI: api }))
const wrappers: VueWrapper[] = []
function render(component: Parameters<typeof mount>[0], props: Record<string, unknown>) {
  const wrapper = mount(component, {
    props,
    attachTo: document.body,
    global: { plugins: [createI18n({ legacy: false, locale: 'en', messages: { en: { admin: en } } })] },
  })
  wrappers.push(wrapper)
  return wrapper
}
async function clickText(text: string) {
  const button = [...document.body.querySelectorAll('button')].find(
    (button) => button.textContent?.trim() === text
  )
  expect(button, `button ${text}`).toBeTruthy()
  button!.click()
  await flushPromises()
}
beforeEach(() => {
  Object.values(api).forEach((mock) => mock.mockReset())
  api.getEvent.mockResolvedValue(detail())
  api.getEvidence.mockResolvedValue(evidence())
  api.getRuntime.mockResolvedValue(runtime())
  api.listFingerprints.mockResolvedValue({items:[]})
})
afterEach(() => {
  wrappers.splice(0).forEach((wrapper) => wrapper.unmount())
  document.body.innerHTML = ''
  document.body.style.overflow = ''
  vi.restoreAllMocks()
})

describe('Overview and requests', () => {
  it('renders nine KPI cards with a percentage rate', () => {
    const wrapper = render(OverviewCards, { kpis: overview().kpis })
    expect(wrapper.findAll('article')).toHaveLength(9)
    expect(wrapper.text()).toContain('3%')
  })
  it('applies all nine filters and resets them together', async () => {
    const wrapper = render(TriggerFilters, { filters: emptyFilters() })
    for (const [label, value] of [
      ['Platform', 'openai'],
      ['Stage', 'upstream'],
      ['Risk category', 'cyber'],
      ['Decision', 'block_request'],
      ['API Key ID', '12'],
      ['Tenant key', 'ace'],
      ['Account ID', '8'],
      ['Request ID', 'req'],
      ['Keyword', 'risk'],
    ])
      await wrapper.get(`[aria-label="${label}"]`).setValue(value)
    await wrapper.get('form').trigger('submit')
    expect(wrapper.emitted('apply')?.[0][0]).toEqual({
      platform: 'openai',
      stage: 'upstream',
      category: 'cyber',
      decision: 'block_request',
      api_key_id: '12',
      tenant_key: 'ace',
      account_id: '8',
      request_id: 'req',
      keyword: 'risk',
    })
    await clickText('Reset')
    expect(wrapper.emitted('apply')?.[1][0]).toEqual(emptyFilters())
  })
  it('validates IDs beyond safe integer precision', async () => {
    const wrapper = render(TriggerFilters, { filters: { ...emptyFilters(), account_id: '9007199254740992' } })
    await wrapper.get('form').trigger('submit')
    expect(wrapper.get('[role="alert"]').text()).toContain('positive integers')
    expect(wrapper.emitted('apply')).toBeUndefined()
  })
  it('renders T1/T2/T3 and unknown provider labels and emits detail/pagination actions', async () => {
    const wrapper = render(TriggerTable, {
      result: {
        items: [
          event(),
          event({ event_id: 'e2', tenant_trust: 'T2', category: 'new_category' }),
          event({ event_id: 'e3', tenant_trust: 'T3' }),
        ],
        total: 30,
        page: 1,
        page_size: 20,
        pages: 2,
      },
    })
    for (const label of ['T1', 'T2', 'T3', 'new_category']) expect(wrapper.text()).toContain(label)
    await wrapper.get('[aria-label="View details event-1"]').trigger('click')
    expect(wrapper.emitted('view')).toEqual([['event-1']])
    await clickText('Next')
    expect(wrapper.emitted('page')).toEqual([[2]])
    await wrapper.get('select').setValue('50')
    expect(wrapper.emitted('pageSize')).toEqual([[50]])
  })
  it('disables table paging while loading', () => {
    const wrapper = render(TriggerTable, {
      loading: true,
      result: { items: [], total: 0, page: 1, page_size: 20, pages: 0 },
    })
    expect(wrapper.findAll('button').every((button) => button.attributes('disabled') !== undefined)).toBe(
      true
    )
  })
})
describe('Live governance', () => {
  it('shows lease pressure and emits each independent action with its current version', async () => {
    const wrapper = render(RuntimeGovernancePanel, { runtime: runtime() })
    for (const label of ['pressure_reclaim', '1800s', '180s']) expect(wrapper.text()).toContain(label)
    for (const label of ['Unfreeze tenant', 'Clear context taint', 'Release account quarantine'])
      await clickText(label)
    expect(wrapper.emitted('action')).toEqual([
      [{ kind: 'deny', id: 'deny-1', version: 4, label: 'user:101' }],
      [{ kind: 'taint', id: 'taint-1', version: 5, label: 'user:101' }],
      [{ kind: 'quarantine', id: 'quarantine-1', version: 6, label: 'Account 8' }],
    ])
  })
  it('filters leases/accounts while retaining global tenant restrictions', () => {
    const wrapper = render(RuntimeGovernancePanel, { runtime: runtime(), platform: 'openai' })
    expect(wrapper.findAll('tbody tr')).toHaveLength(0)
    expect(wrapper.text()).toContain('user:101')
    expect(wrapper.text()).not.toContain('Terms signal')
  })
  it('warns about old inflight and opens the reason-gated lease release action', async () => {
    const data = runtime()
    data.leases[0].last_activity_at = new Date(Date.parse(data.as_of) - 11 * 60_000).toISOString()
    data.leases[0].inflight = 1
    const wrapper = render(RuntimeGovernancePanel, { runtime: data })
    expect(wrapper.get('[data-test="stale-inflight"]').text()).toContain('Long-running inflight')
    await wrapper.get('[data-test="release-lease"]').trigger('click')
    const target = { kind: 'lease', id: '8', version: 0, label: 'Account 8' }
    expect(wrapper.emitted('action')).toEqual([[target]])
    const dialog = render(GovernanceActionDialog, { target })
    await flushPromises()
    expect(document.body.textContent).toContain('Active requests may still be running')
    expect(document.querySelector<HTMLButtonElement>('[data-test="confirm-action"]')!.disabled).toBe(true)
    expect(document.querySelector('[role="dialog"]')!.textContent).not.toContain('v0')
    const textarea = document.querySelector('textarea')!
    textarea.value = 'review interrupted stream'
    textarea.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    api.applyGovernanceAction.mockResolvedValue({ released: true, account_id: 8 })
    document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(api.applyGovernanceAction).toHaveBeenCalledWith('lease', '8', { reason: 'review interrupted stream', expected_version: 0 })
    expect(dialog.emitted('completed')).toEqual([[{ released: true, account_id: 8 }]])
    data.leases[0].inflight = 0
    await wrapper.setProps({ runtime: { ...data } })
    expect(wrapper.find('[data-test="stale-inflight"]').exists()).toBe(false)
  })
  it('requires a reason and posts the reviewed version', async () => {
    const wrapper = render(GovernanceActionDialog, {
      target: { kind: 'deny', id: 'deny-1', version: 4, label: 'ace' },
    })
    await flushPromises()
    expect(document.querySelector<HTMLButtonElement>('[data-test="confirm-action"]')!.disabled).toBe(true)
    const textarea = document.querySelector('textarea')!
    textarea.value = 'ab'
    textarea.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    expect(document.querySelector<HTMLButtonElement>('[data-test="confirm-action"]')!.disabled).toBe(true)
    document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(api.applyGovernanceAction).not.toHaveBeenCalled()
    textarea.value = '  reviewed refusal  '
    textarea.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    api.applyGovernanceAction.mockResolvedValue({ deny_id: 'deny-1', status: 'released', version: 5 })
    document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(api.applyGovernanceAction).toHaveBeenCalledWith('deny', 'deny-1', {
      reason: 'reviewed refusal',
      expected_version: 4,
    })
    expect(wrapper.emitted('completed')?.[0][0]).toMatchObject({ status: 'released', version: 5 })
  })
  it('blocks repeated submission on a 409 until the operator reviews a fresh record', async () => {
    const wrapper = render(GovernanceActionDialog, {
      target: { kind: 'taint', id: 'taint-1', version: 5, label: 'ace' },
    })
    await flushPromises()
    const textarea = document.querySelector('textarea')!
    textarea.value = 'reviewed'
    textarea.dispatchEvent(new Event('input', { bubbles: true }))
    api.applyGovernanceAction.mockRejectedValue({ status: 409 })
    const form = document.querySelector('form')!
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(document.body.textContent).toContain('record changed')
    expect(wrapper.emitted('stale')).toHaveLength(1)
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(api.applyGovernanceAction).toHaveBeenCalledTimes(1)
  })
  it('supports Escape and restores focus/scroll', async () => {
    const opener = document.createElement('button')
    document.body.append(opener)
    opener.focus()
    const wrapper = render(GovernanceActionDialog, {
      target: { kind: 'quarantine', id: 'q', version: 1, label: 'account' },
    })
    await flushPromises()
    expect(document.activeElement?.tagName).toBe('TEXTAREA')
    expect(document.body.style.overflow).toBe('hidden')
    document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    await wrapper.setProps({ target: null })
    expect(document.body.style.overflow).toBe('')
    expect(document.activeElement).toBe(opener)
  })
})
describe('Event drawer', () => {
  it('fetches lazily and renders attribution, thresholds, matches and upstream evidence as inert text', async () => {
    const wrapper = render(TriggerDetailDrawer, { eventId: null })
    expect(api.getEvent).not.toHaveBeenCalled()
    expect(api.getEvidence).not.toHaveBeenCalled()
    await wrapper.setProps({ eventId: 'event-1' })
    await flushPromises()
    expect(api.getEvent).toHaveBeenCalledWith('event-1', expect.any(AbortSignal))
    expect(api.getEvidence).toHaveBeenCalledWith('event-1', expect.any(AbortSignal))
    for (const text of [
      'Proxy 2',
      '3 observations / limit 3',
      '3 near templates / 5 samples',
      '[REDACTED] matched excerpt',
      '<script>alert(1)</script>',
      '<img src=x onerror=alert(1)>',
    ])
      expect(document.body.textContent).toContain(text)
    expect(document.querySelector('script')).toBeNull()
    expect(document.querySelector('img')).toBeNull()
    await clickText('Parent event: parent-1')
    expect(wrapper.emitted('view')).toEqual([['parent-1']])
  })
  it('skips expired evidence but retains attribution', async () => {
    api.getEvent.mockResolvedValue(
      detail({ evidence_meta: { status: 'available', expires_at: '2000-01-01T00:00:00Z' } })
    )
    render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    expect(api.getEvidence).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('Evidence is unavailable')
    expect(document.body.textContent).toContain('Proxy 2')
  })
  it('honors an evidence response that became unavailable after the detail read', async () => {
    api.getEvidence.mockResolvedValue({ ...evidence(), evidence_status: 'expired' })
    render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    expect(document.body.textContent).toContain('Evidence is unavailable')
    expect(document.body.textContent).not.toContain('<script>alert(1)</script>')
  })
  it('retries a detail read failure before loading evidence', async () => {
    api.getEvent.mockRejectedValueOnce(new Error('offline'))
    render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    expect(api.getEvidence).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('Unable to load event details')
    await clickText('Retry')
    expect(api.getEvent).toHaveBeenCalledTimes(2)
    expect(api.getEvidence).toHaveBeenCalledTimes(1)
  })
  it('cancels old reads and ignores out-of-order event responses', async () => {
    let resolveOld!: (value: ReturnType<typeof detail>) => void
    api.getEvent.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveOld = resolve
        })
    )
    const wrapper = render(TriggerDetailDrawer, { eventId: 'old' })
    const oldSignal = api.getEvent.mock.calls[0][1] as AbortSignal
    api.getEvent.mockResolvedValue(detail({ event: event({ event_id: 'new', summary: 'Current event' }) }))
    await wrapper.setProps({ eventId: 'new' })
    await flushPromises()
    resolveOld(detail({ event: event({ summary: 'Stale event' }) }))
    await flushPromises()
    expect(oldSignal.aborted).toBe(true)
    expect(document.body.textContent).toContain('Current event')
    expect(document.body.textContent).not.toContain('Stale event')
  })
  it('retries evidence errors without dropping details', async () => {
    api.getEvidence.mockRejectedValueOnce(new Error('offline'))
    render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    expect(document.body.textContent).toContain('Unable to load evidence')
    await clickText('Retry')
    expect(api.getEvidence).toHaveBeenCalledTimes(2)
    expect(document.body.textContent).toContain('Cannot assist')
  })
  it('resolves the live version before requesting an action', async () => {
    const wrapper = render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    await clickText('Unfreeze tenant')
    expect(api.getRuntime).toHaveBeenCalledTimes(1)
    expect(wrapper.emitted('action')).toEqual([
      [{ kind: 'deny', id: 'deny-1', version: 4, label: 'user:101' }],
    ])
    expect(api.applyGovernanceAction).not.toHaveBeenCalled()
  })
  it('refuses actions for restrictions no longer active', async () => {
    const state = runtime()
    state.denies = []
    api.getRuntime.mockResolvedValue(state)
    const wrapper = render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    await clickText('Unfreeze tenant')
    expect(document.body.textContent).toContain('no longer active')
    expect(wrapper.emitted('action')).toBeUndefined()
  })
  it('closes with Escape/backdrop and traps/restores focus', async () => {
    const opener = document.createElement('button')
    document.body.append(opener)
    opener.focus()
    const wrapper = render(TriggerDetailDrawer, { eventId: 'event-1' })
    await flushPromises()
    expect(document.body.style.overflow).toBe('hidden')
    expect(document.activeElement?.getAttribute('role')).toBe('dialog')
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }))
    expect(document.activeElement?.textContent).toBe('Close')
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    expect(wrapper.emitted('close')).toHaveLength(1)
    document.querySelector<HTMLElement>('[data-test="drawer-overlay"]')!.click()
    expect(wrapper.emitted('close')).toHaveLength(2)
    await wrapper.setProps({ eventId: null })
    expect(document.body.style.overflow).toBe('')
    expect(document.activeElement).toBe(opener)
  })
  it('does not close underneath an active confirmation', async () => {
    const wrapper = render(TriggerDetailDrawer, { eventId: 'event-1', suspended: true })
    await flushPromises()
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    document.querySelector<HTMLElement>('[data-test="drawer-overlay"]')!.click()
    expect(wrapper.emitted('close')).toBeUndefined()
  })
})

it('offers a safe evidence sample shortcut to the policy sandbox', async () => {
  const wrapper = render(TriggerDetailDrawer, { eventId: 'event-1' })
  await flushPromises()
  await clickText('Try this sample in the policy sandbox')
  expect(wrapper.emitted('sandbox')).toEqual([
    [evidence().snapshot!.request!.last_user_turn!.text_preview, 'anthropic']
  ])
})

it('governs cross-tenant fingerprints through the existing reason dialog', async () => {
  const fp = {fingerprint_id:'fp-1', platform:'openai', category:'content_filter',status:'observed',tenant_count:1,hit_count:4,sample_excerpt:'Redacted sample only',source_event_id:'event-1',expires_at:'2026-12-27T00:00:00Z',version:2}
  api.listFingerprints.mockResolvedValue({items:[fp]})
  const panel = render(RuntimeGovernancePanel, {runtime:runtime(), platform:'openai'})
  await flushPromises()
  expect(api.listFingerprints).toHaveBeenCalledWith('openai', undefined, expect.any(AbortSignal))
  expect(panel.get('[data-test="fingerprint-panel"]').text()).toContain('1 independent tenants')
  await clickText('Confirm block')
  const target = panel.emitted('action')?.[0][0]
  expect(target).toEqual({kind:'fingerprint_block',id:'fp-1',version:2,label:fp.sample_excerpt})
  api.applyGovernanceAction.mockResolvedValue({fingerprint_id:'fp-1',status:'blocked',version:3})
  const dialog = render(GovernanceActionDialog, {target})
  expect(document.querySelector<HTMLButtonElement>('[data-test="confirm-action"]')?.disabled).toBe(true)
  const textarea = document.querySelector<HTMLTextAreaElement>('textarea')!
  textarea.value = 'Reviewed explicit template'
  textarea.dispatchEvent(new Event('input', {bubbles:true}))
  await flushPromises()
  document.querySelector('form')!.dispatchEvent(new Event('submit', {bubbles:true,cancelable:true}))
  await flushPromises()
  expect(api.applyGovernanceAction).toHaveBeenCalledWith('fingerprint_block','fp-1',{reason:'Reviewed explicit template',expected_version:2})
  expect(dialog.emitted('completed')?.[0][0]).toMatchObject({fingerprint_id:'fp-1',status:'blocked'})
  await clickText('Dismiss fingerprint')
  expect(panel.emitted('action')?.[1][0]).toMatchObject({kind:'fingerprint_dismiss',id:'fp-1'})
})
it('does not show stale fingerprint results after changing platform and can retry failures', async () => {
  let resolve: (value: unknown) => void = () => {}
  api.listFingerprints.mockReturnValueOnce(new Promise(done => { resolve = done }))
  const panel = render(RuntimeGovernancePanel, {runtime:runtime(), platform:'openai'})
  api.listFingerprints.mockRejectedValueOnce(new Error('unavailable'))
  await panel.setProps({platform:'antigravity'})
  await flushPromises()
  resolve({items:[{fingerprint_id:'stale',sample_excerpt:'stale sample'}]})
  await flushPromises()
  expect(panel.text()).not.toContain('stale sample')
  expect(panel.get('[data-test="fingerprint-panel"] [role="alert"]').exists()).toBe(true)
  api.listFingerprints.mockResolvedValue({items:[]})
  await panel.get('[data-test="fingerprint-panel"] button').trigger('click')
  await flushPromises()
  expect(panel.find('[data-test="fingerprint-panel"] [role="alert"]').exists()).toBe(false)
})

it('refreshes fingerprint rows silently on runtime polling and clears only on platform changes', async () => {
 const fp = {fingerprint_id:'stable', platform:'openai', category:'content_filter',status:'observed',tenant_count:1,hit_count:4,sample_excerpt:'Keep this row while polling',expires_at:'2026-12-27T00:00:00Z',version:2}
 api.listFingerprints.mockResolvedValueOnce({items:[fp]})
 const panel = render(RuntimeGovernancePanel, {runtime:runtime(), platform:'openai'})
 await flushPromises()
 let resolve: (value: unknown) => void = () => {}
 api.listFingerprints.mockReturnValueOnce(new Promise(done => {resolve=done}))
 await panel.setProps({runtime:runtime()})
 expect(panel.get('[data-test="fingerprint-panel"]').text()).toContain(fp.sample_excerpt)
 expect(panel.find('[data-test="fingerprint-panel"] [role="status"]').exists()).toBe(false)
 resolve({items:[{...fp,hit_count:5}]})
 await flushPromises()
 expect(panel.get('[data-test="fingerprint-panel"]').text()).toContain('5 hits')
 api.listFingerprints.mockReturnValueOnce(new Promise(() => {}))
 await panel.setProps({platform:'antigravity'})
 expect(panel.get('[data-test="fingerprint-panel"]').text()).not.toContain(fp.sample_excerpt)
 expect(panel.get('[data-test="fingerprint-panel"] [role="status"]').exists()).toBe(true)
})

it('shows independent exclusive and shared runtime modes while retaining protection status', async () => {
  const w = render(RuntimeGovernancePanel, { runtime: {...runtime(), guard_enabled: true, platform_enabled: {anthropic:true,openai:true,antigravity:true}, exclusive_lease: {anthropic:false,openai:false,antigravity:true}} })
  const summary = w.get('[data-test="lease-mode-summary"]')
  expect(summary.text()).toContain('Shared concurrency mode')
  expect(summary.text()).toContain('Exclusive lease mode')
  await w.setProps({platform:'openai'})
  expect(summary.text()).toContain('Shared concurrency mode')
  expect(summary.text()).not.toContain('Exclusive lease mode')
})
