import { apiClient } from '@/api/client'
import type { AnalyzerConfig, AnalyzerConfigPayload, AnalysisJob, RuleCandidate } from './analyzerTypes'
const base = '/admin/guard'
export const analyzerAPI = {
  async get(signal?: AbortSignal): Promise<{ config: AnalyzerConfig; jobs: AnalysisJob[] }> {
    return (await apiClient.get(`${base}/analyzer`, { signal })).data
  },
  async save(payload: AnalyzerConfigPayload): Promise<AnalyzerConfig> {
    return (await apiClient.put(`${base}/analyzer`, payload)).data
  },
  async test(payload: AnalyzerConfigPayload): Promise<{ connected: boolean; latency_ms: number; error_message: string }> {
    return (await apiClient.post(`${base}/analyzer/test`, payload, { timeout: 190000 })).data
  },
  async run(platform: string): Promise<AnalysisJob> {
    return (await apiClient.post(`${base}/analyzer/run`, { platform }, { timeout: 190000 })).data
  },
  async jobs(limit = 20, offset = 0, signal?: AbortSignal): Promise<{ items: AnalysisJob[] }> {
    return (await apiClient.get(`${base}/analyzer/jobs`, { params: { limit, offset }, signal })).data
  },
  async candidates(platform = '', status = 'pending', limit = 50, offset = 0, signal?: AbortSignal): Promise<{ items: RuleCandidate[] }> {
    return (await apiClient.get(`${base}/candidates`, { params: { platform, status, limit, offset }, signal })).data
  },
}
