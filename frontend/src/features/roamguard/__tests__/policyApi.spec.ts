import { expect, it, vi } from 'vitest'
const client = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn()
}))
vi.mock('@/api/client', () => ({ apiClient: client }))
import { policyAPI } from '../policyApi'
import type { PolicyDraft, PolicySavePayload } from '../policyTypes'
it('uses exact policy API paths and unwraps data only once', async () => {
  const data = { version: 1 }
  client.get.mockResolvedValue({ data })
  client.post.mockResolvedValue({ data })
  client.put.mockResolvedValue({ data })
  expect(await policyAPI.getPolicy()).toBe(data)
  expect(client.get).toHaveBeenLastCalledWith('/admin/roamguard/policy')
  const payload = {
    preset: 'custom',
    rules: [],
    thresholds: {},
    test_samples: ['test']
  } as unknown as PolicyDraft & { test_samples: string[] }
  expect(await policyAPI.validate(payload)).toBe(data)
  expect(client.post).toHaveBeenLastCalledWith('/admin/roamguard/policy/validate', payload)
  const save = {
    ...payload,
    expected_version: 1,
    reason: 'reviewed',
    force_observe_on_import: true
  } as PolicySavePayload
  expect(await policyAPI.save(save)).toBe(data)
  expect(client.put).toHaveBeenLastCalledWith('/admin/roamguard/policy', save)
  expect(await policyAPI.exportSamples()).toBe(data)
  expect(client.get).toHaveBeenLastCalledWith('/admin/roamguard/policy/export-samples', {
    params: { days: 14, limit: 100 }
  })
  const error = { status: 409 }
  client.put.mockRejectedValue(error)
  await expect(policyAPI.save(save)).rejects.toBe(error)
})
