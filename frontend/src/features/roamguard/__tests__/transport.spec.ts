import { afterEach, describe, expect, it } from 'vitest'
import type { AxiosAdapter } from 'axios'
import { apiClient } from '@/api/client'
import { roamGuardAPI } from '../api'
import { event, overview, runtime } from './fixtures'
const originalAdapter = apiClient.defaults.adapter
afterEach(() => {
  apiClient.defaults.adapter = originalAdapter
})
describe('RoamGuard standard response transport', () => {
  it('accepts real Success and Paginated envelopes through the shared interceptor', async () => {
    const overviewData = overview()
    const page = { items: [event()], total: 1, page: 1, page_size: 20, pages: 1 }
    const adapter: AxiosAdapter = async (config) => ({
      data: { code: 0, message: 'success', data: config.url?.endsWith('/overview') ? overviewData : page },
      status: 200,
      statusText: 'OK',
      headers: {},
      config,
    })
    apiClient.defaults.adapter = adapter
    expect(await roamGuardAPI.getOverview(overviewData.window)).toEqual(overviewData)
    expect(await roamGuardAPI.listRequests({ ...overviewData.window, page: 1, page_size: 20 })).toEqual(page)
  })
  it('preserves optimistic mutation results including unschedulable accounts', async () => {
    const adapter: AxiosAdapter = async (config) => ({
      data: {
        code: 0,
        message: 'success',
        data:
          config.method === 'post'
            ? { quarantine_id: 'q', status: 'released', version: 2, account_schedulable: false }
            : runtime(),
      },
      status: 200,
      statusText: 'OK',
      headers: {},
      config,
    })
    apiClient.defaults.adapter = adapter
    expect((await roamGuardAPI.getRuntime()).lease_mode).toBe('pressure_reclaim')
    expect(
      await roamGuardAPI.applyGovernanceAction('quarantine', 'q', { reason: 'reviewed', expected_version: 1 })
    ).toMatchObject({ status: 'released', version: 2, account_schedulable: false })
  })
})
