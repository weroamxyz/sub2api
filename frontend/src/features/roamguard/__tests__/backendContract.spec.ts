import { afterEach, describe, expect, it } from 'vitest'
import type { AxiosAdapter } from 'axios'
import { apiClient } from '@/api/client'
import { roamGuardAPI } from '../api'
import { DECISIONS, STAGES } from '../viewModel'
// Recorded by real Gin handlers, checked for schema drift by the Go test suite.
import contract from '../../../../../backend/internal/roamguard/testdata/admin_contract.json'

const originalAdapter = apiClient.defaults.adapter
afterEach(() => { apiClient.defaults.adapter = originalAdapter })
function respond(envelope: unknown) {
  const adapter: AxiosAdapter = async (config) => ({
    data: envelope, status: 200, statusText: 'OK', headers: {}, config,
  })
  apiClient.defaults.adapter = adapter
}
describe('RoamGuard frontend against real backend handler responses', () => {
  it('reads all five queries with the backend envelope, exact field names and nullable evidence', async () => {
    respond(contract.overview)
    expect(await roamGuardAPI.getOverview(contract.overview.data.window as Parameters<typeof roamGuardAPI.getOverview>[0]))
      .toEqual(contract.overview.data)
    const pageQuery = { ...contract.overview.data.window, page: 1, page_size: 20 }
    respond(contract.requests)
    const page = await roamGuardAPI.listRequests(pageQuery)
    expect(page).toEqual(contract.requests.data)
    expect(STAGES).toContain(page.items[0].stage)
    expect(DECISIONS).toContain(page.items[0].decision)
    expect(page.items[0].parent_event_id).toBeNull()
    expect(page.items[0].proxy_id).toBeNull()
    respond(contract.event)
    expect(await roamGuardAPI.getEvent('event')).toEqual(contract.event.data)
    respond(contract.evidence)
    expect(await roamGuardAPI.getEvidence('event')).toEqual(contract.evidence.data)
    respond(contract.expired_evidence)
    const expired = await roamGuardAPI.getEvidence('event')
    expect(expired.evidence_status).toBe('expired')
    expect(expired.snapshot).toBeNull()
    respond(contract.runtime)
    const runtime = await roamGuardAPI.getRuntime()
    expect(runtime).toEqual(contract.runtime.data)
    expect(runtime.quarantines[0].reason_code).toBe('TOS_VIOLATION')
  })
  it('preserves empty arrays and the shared paginator minimum of one page', async () => {
    respond(contract.empty_requests)
    const page = await roamGuardAPI.listRequests({ ...contract.overview.data.window, page: 1, page_size: 20 })
    expect(page).toMatchObject({ items: [], total: 0, pages: 1 })
    respond(contract.empty_runtime)
    expect(await roamGuardAPI.getRuntime()).toMatchObject({ leases: [], denies: [], taints: [], quarantines: [] })
  })
  it.each([
    ['deny', contract.release_deny], ['taint', contract.clear_taint], ['quarantine', contract.release_quarantine],
  ] as const)('reads the %s mutation result without losing its identifier or version', async (kind, envelope) => {
    respond(envelope)
    expect(await roamGuardAPI.applyGovernanceAction(kind, 'control', { reason: '人工审核通过', expected_version: 1 }))
      .toEqual(envelope.data)
  })
})
