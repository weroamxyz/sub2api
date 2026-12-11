import { beforeEach, describe, expect, it, vi } from 'vitest'
const client = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('@/api/client', () => ({ apiClient: client }))
import { roamGuardAPI as api } from '../api'
import { detail, evidence, overview, runtime } from './fixtures'
import { resolveTimeWindow } from '../viewModel'

describe('RoamGuard REST contract', () => {
  beforeEach(() => {
    client.get.mockReset()
    client.post.mockReset()
  })
  it('reads unwrapped overview payload once and passes the exact query/signal', async () => {
    const data = overview(),
      signal = new AbortController().signal
    const params = { ...resolveTimeWindow('24h'), platform: 'openai', category: 'cyber', api_key_id: 1 }
    client.get.mockResolvedValue({ data })
    expect(await api.getOverview(params, signal)).toBe(data)
    expect(client.get).toHaveBeenCalledWith('/admin/roamguard/overview', { params, signal })
  })
  it('preserves the paginated data object without introducing a second envelope', async () => {
    const data = { items: [detail().event], total: 1, page: 1, page_size: 20, pages: 1 }
    const params = {
      page: 1,
      page_size: 20,
      start_time: 'start',
      end_time: 'end',
      stage: 'upstream',
      category: 'cyber',
      decision: 'block_request',
      api_key_id: 1,
      tenant_key: 'ace',
      account_id: 8,
      request_id: 'req',
      keyword: 'test',
      platform: 'anthropic',
    }
    client.get.mockResolvedValue({ data })
    expect(await api.listRequests(params)).toBe(data)
    expect(client.get).toHaveBeenCalledWith('/admin/roamguard/requests', { params, signal: undefined })
  })
  it('encodes event identifiers and supports cancellation of detail/evidence/runtime reads', async () => {
    const signal = new AbortController().signal
    for (const [method, path, data] of [
      [api.getEvent, '/events/a%2Fb%20c', detail()],
      [api.getEvidence, '/events/a%2Fb%20c/evidence', evidence()],
    ] as const) {
      client.get.mockResolvedValue({ data })
      expect(await method('a/b c', signal)).toBe(data)
      expect(client.get).toHaveBeenLastCalledWith(`/admin/roamguard${path}`, { signal })
    }
    client.get.mockResolvedValue({ data: runtime() })
    await api.getRuntime(signal)
    expect(client.get).toHaveBeenLastCalledWith('/admin/roamguard/runtime', { signal })
  })
  it.each([
    ['deny', 'denies', 'release'],
    ['taint', 'taints', 'clear'],
    ['quarantine', 'account-quarantines', 'release'],
  ] as const)(
    'posts independent %s actions with reason and optimistic version',
    async (kind, resource, action) => {
      const payload = { reason: 'Reviewed by operator', expected_version: 7 }
      const result = {
        status: action === 'clear' ? 'cleared' : 'released',
        version: 8,
        account_schedulable: false,
      }
      client.post.mockResolvedValue({ data: result })
      expect(await api.applyGovernanceAction(kind, 'id/1', payload)).toBe(result)
      expect(client.post).toHaveBeenCalledWith(`/admin/roamguard/${resource}/id%2F1/${action}`, payload)
    }
  )
  it('propagates stale-version errors without automatic mutation retries', async () => {
    const error = { status: 409 }
    client.post.mockRejectedValue(error)
    await expect(
      api.applyGovernanceAction('deny', 'd', { reason: 'review', expected_version: 1 })
    ).rejects.toBe(error)
    expect(client.post).toHaveBeenCalledTimes(1)
  })
})
