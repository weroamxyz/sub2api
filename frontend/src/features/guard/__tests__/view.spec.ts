import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import en from '@/i18n/locales/en/admin/guard'
import GuardView from '../GuardView.vue'
import { detail, evidence, overview, runtime } from './fixtures'
const api = vi.hoisted(() => ({
  getOverview: vi.fn(),
  listRequests: vi.fn(),
  getEvent: vi.fn(),
  getEvidence: vi.fn(),
  getRuntime: vi.fn(),
  applyGovernanceAction: vi.fn(),
}))
const analyzer = vi.hoisted(() => ({candidates:vi.fn(),get:vi.fn(),jobs:vi.fn()}))
vi.mock('../analyzerApi', () => ({analyzerAPI:analyzer}))
const statusAPI = vi.hoisted(() => ({getPolicy:vi.fn()}))
vi.mock('../policyApi', () => ({ policyAPI: statusAPI }))
vi.mock('../api', () => ({ guardAPI: api }))
vi.mock('@/components/layout/AppLayout.vue', () => ({ default: { template: '<main><slot /></main>' } }))
vi.mock('vue-chartjs', () => ({ Bar: { props: ['data', 'options'], template: '<div data-test="chart" />' } }))
let wrapper: VueWrapper | undefined
beforeEach(() => {
  analyzer.candidates.mockReset().mockResolvedValue({items:[{candidate_id:'pending-1'}]})
  analyzer.get.mockReset().mockRejectedValue(new Error('not configured'))
  analyzer.jobs.mockReset().mockResolvedValue({items:[]})
  statusAPI.getPolicy.mockReset().mockRejectedValue(new Error('offline'))
  Object.values(api).forEach((mock) => mock.mockReset())
  api.getOverview.mockResolvedValue(overview())
  api.getRuntime.mockResolvedValue(runtime())
  api.listRequests.mockResolvedValue({ items: [detail().event], page: 1, page_size: 20, total: 30, pages: 2 })
  api.getEvent.mockResolvedValue(detail())
  api.getEvidence.mockResolvedValue(evidence())
})
afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  vi.useRealTimers()
  document.body.innerHTML = ''
})
async function render() {
  wrapper = mount(GuardView, {
    attachTo: document.body,
    global: {
      plugins: [
        createI18n({
          legacy: false,
          locale: 'en',
          messages: { en: { nav: { securityAudit: 'Security audit' }, admin: en } },
        }),
      ],
    },
  })
  await flushPromises()
  return wrapper
}
describe('Guard workspaces', () => {
  it('routes a drawer evidence sample to the policy sandbox', async () => {
    const view = await render()
    view.findComponent({name:'TriggerDetailDrawer'}).vm.$emit('sandbox','redacted sample','openai')
    await flushPromises()
    expect(view.get('#guard-tab-policy').attributes('aria-selected')).toBe('true')
    expect(view.findComponent({name:'PolicyCenterPanel'}).props('sample')).toBe('redacted sample')
    expect(view.findComponent({name:'PolicyCenterPanel'}).props('samplePlatform')).toBe('openai')
  })

  it('navigates the workspace tabs with the keyboard', async () => {
    const view = await render()
    await view.get('#guard-tab-overview').trigger('keydown', { key: 'ArrowRight' })
    await flushPromises()
    expect(view.get('#guard-tab-requests').attributes('aria-selected')).toBe('true')
    expect(document.activeElement?.id).toBe('guard-tab-requests')
    await view.get('#guard-tab-requests').trigger('keydown', { key: 'End' })
    await flushPromises()
    expect(view.get('#guard-tab-analyzer').attributes('aria-selected')).toBe('true')
    expect(document.activeElement?.id).toBe('guard-tab-analyzer')
    await view.get('#guard-tab-analyzer').trigger('keydown', {key:'ArrowRight'})
    expect(view.get('#guard-tab-overview').attributes('aria-selected')).toBe('true')
    await view.get('#guard-tab-overview').trigger('keydown', {key:'End'})
    await view.get('#guard-tab-analyzer').trigger('keydown', {key:'Home'})
    expect(view.get('#guard-tab-overview').attributes('aria-selected')).toBe('true')
  })
  it('loads an overview and applies global time/platform filters to requests', async () => {
    const view = await render()
    expect(api.getOverview).toHaveBeenCalledWith(
      expect.objectContaining({ granularity: '1h' }),
      expect.any(AbortSignal)
    )
    expect(view.findAll('[data-test="overview-cards"] article')).toHaveLength(9)
    await view.get('[aria-label="Time range"]').setValue('1h')
    await flushPromises()
    expect(api.getOverview).toHaveBeenLastCalledWith(
      expect.objectContaining({ granularity: '5m' }),
      expect.any(AbortSignal)
    )
    await view.get('[aria-label="Platform"]').setValue('openai')
    await flushPromises()
    await view.get('#guard-tab-requests').trigger('click')
    await flushPromises()
    expect(api.listRequests).toHaveBeenLastCalledWith(
      expect.objectContaining({ platform: 'openai', page: 1, page_size: 20 }),
      expect.any(AbortSignal)
    )
    const next = view.findAll('button').find((button) => button.text() === 'Next')!
    await next.trigger('click')
    await flushPromises()
    expect(api.listRequests).toHaveBeenLastCalledWith(
      expect.objectContaining({ page: 2 }),
      expect.any(AbortSignal)
    )
    await view.get('[aria-label="Keyword"]').setValue('risk')
    await view.get('form').trigger('submit')
    await flushPromises()
    expect(api.listRequests).toHaveBeenLastCalledWith(
      expect.objectContaining({ page: 1, keyword: 'risk' }),
      expect.any(AbortSignal)
    )
  })
  it('opens an overview tenant event only when selected', async () => {
    const view = await render()
    expect(api.getEvent).not.toHaveBeenCalled()
    const tenant = view.findAll('button').find((button) => button.text() === 'user:101')!
    await tenant.trigger('click')
    await flushPromises()
    expect(api.getEvent).toHaveBeenCalledWith('event-1', expect.any(AbortSignal))
    expect(document.querySelector('[data-test="detail-drawer"]')).not.toBeNull()
  })
  it('polls only the visible runtime workspace and stops after unmount', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    const view = await render()
    await vi.advanceTimersByTimeAsync(15000)
    expect(api.getRuntime).toHaveBeenCalledTimes(1)
    await view.get('#guard-tab-runtime').trigger('click')
    await flushPromises()
    expect(api.getRuntime).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(15000)
    await flushPromises()
    expect(api.getRuntime).toHaveBeenCalledTimes(3)
    view.unmount()
    wrapper = undefined
    await vi.advanceTimersByTimeAsync(30000)
    expect(api.getRuntime).toHaveBeenCalledTimes(3)
  })
  it('retries overview read errors and does not present a failed load as zeros', async () => {
    api.getOverview.mockRejectedValueOnce(new Error('offline'))
    const view = await render()
    expect(view.get('[role="alert"]').text()).toContain('Unable to load')
    expect(view.find('[data-test="overview-cards"]').exists()).toBe(false)
    await view.get('[role="alert"] button').trigger('click')
    await flushPromises()
    expect(view.find('[role="alert"]').exists()).toBe(false)
    expect(view.find('[data-test="overview-cards"]').exists()).toBe(true)
  })
})

it('shows a disabled platform banner from runtime and opens policy directly', async () => {
 api.getRuntime.mockResolvedValue({...runtime(),guard_enabled:true,platform_enabled:{anthropic:true,openai:false,antigravity:true}})
 const view=await render()
 await view.get('#guard-tab-runtime').trigger('click'); await flushPromises()
 expect(view.get('[data-test="bypass-banner"]').text()).toContain('Codex (OpenAI)')
 expect(view.get('[data-test="bypass-banner"]').text()).not.toContain('Claude')
 await view.get('[data-test="bypass-policy"]').trigger('click'); await flushPromises()
 expect(view.get('#guard-tab-policy').attributes('aria-selected')).toBe('true')
})
it('loads global disabled state on the overview and updates only after a saved policy event', async () => {
 const policy={enabled:false,platforms:{anthropic:{enabled:true},openai:{enabled:true},antigravity:{enabled:true}}}
 statusAPI.getPolicy.mockResolvedValue(policy)
 const view=await render()
 expect(view.get('[data-test="bypass-banner"]').text()).toContain('Global Guard is off')
 // A late fetch must not replace a newer successful save notification.
 statusAPI.getPolicy.mockRejectedValue(new Error('offline'))
 await view.get('#guard-tab-policy').trigger('click'); await flushPromises()
 view.findComponent({name:'PolicyCenterPanel'}).vm.$emit('policy',{...policy,enabled:true})
 await flushPromises()
 expect(view.find('[data-test="bypass-banner"]').exists()).toBe(false)
})

it('keeps runtime forced-off status authoritative over a late enabled policy response', async () => {
 let resolvePolicy!: (value: unknown) => void
 statusAPI.getPolicy.mockReturnValue(new Promise(resolve => { resolvePolicy=resolve }))
 api.getRuntime.mockResolvedValue({...runtime(),guard_enabled:false,platform_enabled:{anthropic:false,openai:false,antigravity:false}})
 const view=await render()
 expect(view.get('[data-test="bypass-banner"]').text()).toContain('Global Guard is off')
 resolvePolicy({enabled:true,platforms:{anthropic:{enabled:true},openai:{enabled:true},antigravity:{enabled:true}}})
 await flushPromises()
 expect(view.get('[data-test="bypass-banner"]').text()).toContain('Global Guard is off')
})
it('refreshes actual runtime after a saved policy and retains environment-forced off state', async () => {
 const view=await render()
 await view.get('#guard-tab-policy').trigger('click'); await flushPromises()
 api.getRuntime.mockResolvedValue({...runtime(),guard_enabled:false,platform_enabled:{anthropic:false,openai:false,antigravity:false}})
 const before=api.getRuntime.mock.calls.length
 view.findComponent({name:'PolicyCenterPanel'}).vm.$emit('policy',{enabled:true,platforms:{anthropic:{enabled:true},openai:{enabled:true},antigravity:{enabled:true}}})
 await flushPromises()
 expect(api.getRuntime).toHaveBeenCalledTimes(before+1)
 expect(view.get('[data-test="bypass-banner"]').text()).toContain('Global Guard is off')
})
it('drops a stale runtime response that arrives after the post-save refresh', async () => {
 let resolveOld!: (value: unknown) => void
 api.getRuntime.mockReturnValueOnce(new Promise(resolve=>{resolveOld=resolve}))
 const view=await render()
 await view.get('#guard-tab-policy').trigger('click'); await flushPromises()
 api.getRuntime.mockResolvedValue({...runtime(),guard_enabled:true,platform_enabled:{anthropic:true,openai:true,antigravity:true}})
 view.findComponent({name:'PolicyCenterPanel'}).vm.$emit('policy',{enabled:true,platforms:{anthropic:{enabled:true},openai:{enabled:true},antigravity:{enabled:true}}})
 await flushPromises()
 resolveOld({...runtime(),guard_enabled:false}); await flushPromises()
 expect(view.find('[data-test="bypass-banner"]').exists()).toBe(false)
})

it('shows pending approvals before the fifth tab is visited without polling and refreshes policy on approval', async () => {
 vi.useFakeTimers({toFake:['setInterval','clearInterval']})
 const view = await render()
 expect(view.findAll('[role=tab]')).toHaveLength(5)
 expect(view.get('[data-test=analyzer-pending-count]').text()).toBe('1')
 expect(view.findComponent({name:'AnalyzerPanel'}).exists()).toBe(false)
 await vi.advanceTimersByTimeAsync(30000)
 expect(analyzer.candidates).toHaveBeenCalledTimes(1)
 await view.get('#guard-tab-policy').trigger('click');await flushPromises()
 const policy = view.findComponent({name:'PolicyCenterPanel'})
 const before = policy.props('refreshToken')
 await view.get('#guard-tab-analyzer').trigger('click');await flushPromises()
 expect(view.get('#guard-panel-analyzer').attributes('aria-labelledby')).toBe('guard-tab-analyzer')
 const panel = view.findComponent({name:'AnalyzerPanel'})
 expect(panel.props('active')).toBe(true)
 panel.vm.$emit('approved');await flushPromises()
 expect(policy.props('refreshToken')).toBe(before+1)
 analyzer.candidates.mockResolvedValue({items:[]})
 panel.vm.$emit('pendingCount');await flushPromises()
 expect(view.find('[data-test=analyzer-pending-count]').exists()).toBe(false)
 await view.get('#guard-tab-overview').trigger('click');await flushPromises()
 expect(panel.props('active')).toBe(false)
})
