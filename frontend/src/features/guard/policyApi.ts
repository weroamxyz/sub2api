import { apiClient } from '@/api/client'
import type {
  GuardPlatform,
  PolicyDocument,
  PolicyDraft,
  PolicySavePayload,
  PolicyValidationResult,
  SampleExportBundle
} from './policyTypes'
const basePath = '/admin/guard/policy'
export const policyAPI = {
  async getPolicy(): Promise<PolicyDocument> {
    return (await apiClient.get<PolicyDocument>(basePath)).data
  },
  async validate(
    payload: PolicyDraft & { platform: GuardPlatform; test_samples: string[] }
  ): Promise<PolicyValidationResult> {
    return (await apiClient.post<PolicyValidationResult>(`${basePath}/validate`, payload)).data
  },
  async save(payload: PolicySavePayload): Promise<PolicyDocument> {
    return (await apiClient.put<PolicyDocument>(basePath, payload)).data
  },
  async exportSamples(days = 14, limit = 100, platform: GuardPlatform | '' = ''): Promise<SampleExportBundle> {
    return (
      await apiClient.get<SampleExportBundle>(`${basePath}/export-samples`, {
        params: { days, limit, ...(platform ? {platform} : {}) }
      })
    ).data
  }
}
