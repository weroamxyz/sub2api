import { apiClient } from '@/api/client'
import type {
  Overview,
  OverviewQuery,
  RequestPage,
  RequestQuery,
  EventDetail,
  Evidence,
  Runtime,
  ActionKind,
  ActionPayload,
  ActionResult,
} from './types'

const basePath = '/admin/roamguard'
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
  const paths = { deny: 'denies', taint: 'taints', quarantine: 'account-quarantines' }
  const verb = kind === 'taint' ? 'clear' : 'release'
  return (
    await apiClient.post<ActionResult>(
      `${basePath}/${paths[kind]}/${encodeURIComponent(id)}/${verb}`,
      payload
    )
  ).data
}
export const roamGuardAPI = {
  getOverview,
  listRequests,
  getEvent,
  getEvidence,
  getRuntime,
  applyGovernanceAction,
}
