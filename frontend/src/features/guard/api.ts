import { apiClient } from '@/api/client'
import type {
  Overview,
  OverviewQuery,
  RequestPage,
  RequestQuery,
  EventDetail,
  Evidence,
  Runtime,
  RefusalFingerprint,
  ActionKind,
  ActionPayload,
  ActionResult,
} from './types'

const basePath = '/admin/guard'
// apiClient already unwraps response.Success / response.Paginated once.
export async function getOverview(params: OverviewQuery, signal?: AbortSignal): Promise<Overview> {
  return (await apiClient.get<Overview>(`${basePath}/overview`, { params, signal })).data
}
export async function listRequests(params: RequestQuery, signal?: AbortSignal): Promise<RequestPage> {
  return (await apiClient.get<RequestPage>(`${basePath}/requests`, { params, signal })).data
}
export async function getEvent(id: string, signal?: AbortSignal): Promise<EventDetail> {
  return (await apiClient.get<EventDetail>(`${basePath}/events/${encodeURIComponent(id)}`, { signal })).data
}
export async function getEvidence(id: string, signal?: AbortSignal): Promise<Evidence> {
  return (await apiClient.get<Evidence>(`${basePath}/events/${encodeURIComponent(id)}/evidence`, { signal }))
    .data
}
export async function getRuntime(signal?: AbortSignal): Promise<Runtime> {
  return (await apiClient.get<Runtime>(`${basePath}/runtime`, { signal })).data
}
export async function applyGovernanceAction(
  kind: ActionKind,
  id: string,
  payload: ActionPayload
): Promise<ActionResult> {
  if (kind === 'lease') {
    return (await apiClient.post<ActionResult>(`${basePath}/leases/${encodeURIComponent(id)}/release`, { reason: payload.reason })).data
  }
  if (kind === 'candidate_observe' || kind === 'candidate_block' || kind === 'candidate_reject') {
    const reject = kind === 'candidate_reject'
    const result = (await apiClient.post<{candidate: {candidate_id: string; status: string; version: number}; policy_version: number}>(
      `${basePath}/candidates/${encodeURIComponent(id)}/${reject ? 'reject' : 'approve'}`,
      {...payload, ...(reject ? {} : {mode: kind === 'candidate_block' ? 'block' : 'observe'})}
    )).data
    return {...result.candidate, policy_version: result.policy_version}
  }
  if (kind === 'fingerprint_block' || kind === 'fingerprint_dismiss') {
    const verb = kind === 'fingerprint_block' ? 'block' : 'dismiss'
    return (await apiClient.post<ActionResult>(`${basePath}/fingerprints/${encodeURIComponent(id)}/${verb}`, payload)).data
  }
  const paths = { deny: 'denies', taint: 'taints', quarantine: 'account-quarantines' }
  const verb = kind === 'taint' ? 'clear' : 'release'
  return (
    await apiClient.post<ActionResult>(
      `${basePath}/${paths[kind]}/${encodeURIComponent(id)}/${verb}`,
      payload
    )
  ).data
}
export async function listFingerprints(platform?: string, status?: string, signal?: AbortSignal, page: {limit?: number; offset?: number} = {}): Promise<{items: RefusalFingerprint[]; limit: number; offset: number}> {
 return (await apiClient.get<{items: RefusalFingerprint[]; limit: number; offset: number}>(`${basePath}/fingerprints`, {params:{platform,status,...page},signal})).data
}
export const guardAPI = {
  listFingerprints,
  getOverview,
  listRequests,
  getEvent,
  getEvidence,
  getRuntime,
  applyGovernanceAction,
}
