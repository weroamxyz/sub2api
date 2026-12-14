import { beforeEach, describe, expect, it, vi } from 'vitest'
const client = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('@/api/client', () => ({ apiClient: client }))
import { guardAPI as api } from '../api'
import { detail, evidence, overview, runtime } from './fixtures'
import { resolveTimeWindow } from '../viewModel'

describe('Guard REST contract', () => {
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
    expect(client.get).toHaveBeenCalledWith('/admin/guard/overview', { params, signal })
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
    expect(client.get).toHaveBeenCalledWith('/admin/guard/requests', { params, signal: undefined })
  })
  it('encodes event identifiers and supports cancellation of detail/evidence/runtime reads', async () => {
    const signal = new AbortController().signal
    for (const [method, path, data] of [
      [api.getEvent, '/events/a%2Fb%20c', detail()],
      [api.getEvidence, '/events/a%2Fb%20c/evidence', evidence()],
    ] as const) {
      client.get.mockResolvedValue({ data })
      expect(await method('a/b c', signal)).toBe(data)
      expect(client.get).toHaveBeenLastCalledWith(`/admin/guard${path}`, { signal })
    }
    client.get.mockResolvedValue({ data: runtime() })
    await api.getRuntime(signal)
    expect(client.get).toHaveBeenLastCalledWith('/admin/guard/runtime', { signal })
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
      expect(client.post).toHaveBeenCalledWith(`/admin/guard/${resource}/id%2F1/${action}`, payload)
    }
  )
  it('releases a lease with a reason and no unrelated optimistic version', async () => {
    const result = { released: true, account_id: 8 }
    client.post.mockResolvedValue({ data: result })
    expect(await api.applyGovernanceAction('lease', '8', { reason: 'review interrupted stream', expected_version: 0 })).toBe(result)
    expect(client.post).toHaveBeenCalledWith('/admin/guard/leases/8/release', { reason: 'review interrupted stream' })
  })
  it('passes bounded fingerprint filters and paging without exposing tenant identities', async () => {
    const signal = new AbortController().signal
    const data = {items:[],limit:20,offset:40}
    client.get.mockResolvedValue({data})
    expect(await api.listFingerprints('openai','blocked',signal,{limit:20,offset:40})).toBe(data)
    expect(client.get).toHaveBeenCalledWith('/admin/guard/fingerprints',{params:{platform:'openai',status:'blocked',limit:20,offset:40},signal})
  })
  it.each(['fingerprint_block','fingerprint_dismiss'] as const)('posts %s with encoded ID, reason and version', async kind => {
    const payload = {reason:'Reviewed fingerprint',expected_version:2}
    client.post.mockResolvedValue({data:{version:3}})
    await api.applyGovernanceAction(kind,'id/1',payload)
    expect(client.post).toHaveBeenCalledWith(`/admin/guard/fingerprints/id%2F1/${kind === 'fingerprint_block' ? 'block' : 'dismiss'}`,payload)
  })
  it('propagates stale-version errors without automatic mutation retries', async () => {
    const error = { status: 409 }
    client.post.mockRejectedValue(error)
    await expect(
      api.applyGovernanceAction('deny', 'd', { reason: 'review', expected_version: 1 })
    ).rejects.toBe(error)
    expect(client.post).toHaveBeenCalledTimes(1)
  })
})
