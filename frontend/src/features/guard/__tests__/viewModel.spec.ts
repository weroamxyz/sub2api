import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import en from '@/i18n/locales/en/admin/guard'
import zh from '@/i18n/locales/zh/admin/guard'
import TriggerDetailDrawer from '../components/TriggerDetailDrawer.vue'
import TriggerFilters from '../components/TriggerFilters.vue'
import {
  categoryClass,
  CATEGORIES,
  STAGES,
  DECISIONS,
  emptyFilters,
  formatMetric,
  formatTime,
  positiveID,
  requestQuery,
  resolveAction,
  resolveTimeWindow,
  safeJSON,
  trendDatasets,
} from '../viewModel'
import { detail, event, evidence, now, overview, policyFixture, runtime } from './fixtures'

const drawerAPI = vi.hoisted(() => ({
  getEvent: vi.fn(),
  getEvidence: vi.fn(),
  getRuntime: vi.fn(),
}))
vi.mock('../api', () => ({ guardAPI: drawerAPI }))

afterEach(() => {
  document.body.innerHTML = ''
  document.body.style.overflow = ''
  vi.restoreAllMocks()
})

describe('Guard view model', () => {
  it('offers the stages, decisions and extended categories emitted by the backend', () => {
    expect(STAGES).toEqual(['ingress', 'upstream', 'terminal', 'lease', 'egress'])
    expect(DECISIONS).toEqual(['observe', 'observe_request', 'block_request', 'throttle', 'quarantine_tenant', 'quarantine_account'])
    expect(CATEGORIES).toEqual(expect.arrayContaining([
      'cryptanalysis', 'bio', 'general_harms', 'null', 'lease_busy',
      'tenant_frozen', 'account_on_hold', 'organization_disabled', 'account_deactivated',
      'unofficial_client',
    ]))
    expect(en.guard.categories.unofficial_client).toBe('Unofficial client')
    expect(zh.guard.categories.unofficial_client).toBe('非官方客户端')
    expect(policyFixture().platforms.antigravity.official_client_only).toBe(false)
  })
  it('filters unofficial_client events in TriggerFilters and requestQuery', async () => {
    const wrapper = mount(TriggerFilters, {
      props: { filters: emptyFilters() },
      global: {
        plugins: [createI18n({ legacy: false, locale: 'en', messages: { en: { admin: en } } })],
      },
    })
    const categorySelect = wrapper.get('[aria-label="Risk category"]')
    expect(categorySelect.text()).toContain('Unofficial client')
    await categorySelect.setValue('unofficial_client')
    await wrapper.get('form').trigger('submit')
    const applied = wrapper.emitted('apply')?.[0]?.[0]
    expect(applied).toMatchObject({ category: 'unofficial_client' })
    expect(
      requestQuery(applied!, resolveTimeWindow('1h', Date.parse(now)), 1, 20)
    ).toMatchObject({ category: 'unofficial_client' })
    wrapper.unmount()
  })
  it('renders unofficial_client attribution in TriggerDetailDrawer as inert plain text', async () => {
    const ev = evidence()
    ev.snapshot!.trigger!.reason_code = 'unsupported_protocol_responses'
    ev.snapshot!.trigger!.client = {
      ua: 'codex_exec/0.179.0 <script>alert(1)</script>',
      originator: 'codex_cli_rs <img src=x onerror=alert(1)>',
      family: 'CODEX_CLI',
      source: 'gateway_header',
      assurance: 'rejected_foreign_protocol',
    }
    drawerAPI.getEvent.mockResolvedValue(
      detail({
        event: event({
          platform: 'antigravity',
          stage: 'ingress',
          category: 'unofficial_client',
          decision: 'block_request',
          http_status_client: 403,
          http_status_upstream: 0,
        }),
      })
    )
    drawerAPI.getEvidence.mockResolvedValue(ev)
    const wrapper = mount(TriggerDetailDrawer, {
      props: { eventId: 'event-agy-1' },
      attachTo: document.body,
      global: {
        plugins: [createI18n({ legacy: false, locale: 'en', messages: { en: { admin: en } } })],
      },
    })
    await flushPromises()
    const attribution = document.querySelector('[data-test="client-attribution"]')
    expect(attribution).not.toBeNull()
    expect(document.body.textContent).toContain('Unofficial client')
    expect(attribution!.textContent).toContain('codex_exec/0.179.0 <script>alert(1)</script>')
    expect(attribution!.textContent).toContain('codex_cli_rs <img src=x onerror=alert(1)>')
    expect(attribution!.textContent).toContain('CODEX_CLI')
    expect(attribution!.textContent).toContain('gateway_header')
    expect(attribution!.textContent).toContain('rejected_foreign_protocol')
    expect(document.querySelector('script')).toBeNull()
    expect(document.querySelector('img')).toBeNull()
    wrapper.unmount()
  })
  it.each([
    ['1h', 3600000, '5m'],
    ['24h', 86400000, '1h'],
    ['7d', 604800000, '1d'],
  ] as const)('makes the exact %s UTC time window', (range, duration, granularity) => {
    const result = resolveTimeWindow(range, Date.parse(now))
    expect(Date.parse(result.end_time) - Date.parse(result.start_time)).toBe(duration)
    expect(result).toMatchObject({ end_time: now, granularity })
  })
  it('trims filters, omits empty values and preserves page contract', () => {
    expect(
      requestQuery(
        {
          ...emptyFilters(),
          platform: ' openai ',
          api_key_id: ' 12 ',
          account_id: '08',
          tenant_key: ' ace ',
          request_id: ' r ',
          keyword: ' risk ',
        },
        resolveTimeWindow('1h', Date.parse(now)),
        2,
        50
      )
    ).toMatchObject({
      page: 2,
      page_size: 50,
      platform: 'openai',
      api_key_id: 12,
      account_id: 8,
      tenant_key: 'ace',
      request_id: 'r',
      keyword: 'risk',
    })
    const result = requestQuery(emptyFilters(), resolveTimeWindow('24h'), 0, 20)
    expect(result.page).toBe(1)
    expect(result).not.toHaveProperty('granularity')
    expect(result).not.toHaveProperty('api_key_id')
  })
  it.each(['0', '-1', '1.5', 'abc', '1e3', '9007199254740992'])(
    'rejects unsafe ID %s instead of silently dropping the filter',
    (value) => expect(() => positiveID(value)).toThrow('invalid_id')
  )
  it('formats rates as ratios, handles zero and invalid time, and retains evidence as text', () => {
    expect(positiveID(' ')).toBeUndefined()
    expect(formatMetric('trigger_rate', 0.03)).toBe('3%')
    expect(formatMetric('trigger_rate', 0)).toBe('0%')
    expect(formatMetric('evaluated_requests', 1000)).toBe('1,000')
    expect(formatTime('bad')).toBe('—')
    expect(formatTime(null)).toBe('—')
    expect(safeJSON('<script>bad</script>')).toBe('<script>bad</script>')
    expect(safeJSON({ reason: 'redacted' })).toContain('redacted')
    expect(safeJSON(null)).toBe('—')
    expect(categoryClass('cyber')).toContain('dark:')
  })
  it('stacks category counts without adding overlapping lifecycle totals', () => {
    const datasets = trendDatasets(overview().trends, (key) => key)
    expect(datasets.find((item) => item.label === 'frontier_llm')?.data).toEqual([2])
    expect(datasets.find((item) => item.label === 'other')?.data).toEqual([0])
    expect(datasets).toHaveLength(14)
  })
  it.each([
    ['deny', 'deny-1', 4],
    ['taint', 'taint-1', 5],
    ['quarantine', 'quarantine-1', 6],
  ] as const)('resolves %s from live records with the current version', (kind, id, version) => {
    expect(resolveAction(runtime(), kind, id)).toMatchObject({ kind, id, version })
    expect(resolveAction(runtime(), kind, 'missing')).toBeNull()
  })
  it('does not allow releasing inactive records', () => {
    const state = runtime()
    state.denies[0].status = 'released'
    expect(resolveAction(state, 'deny', 'deny-1')).toBeNull()
  })
})
