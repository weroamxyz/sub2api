<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import AppLayout from '@/components/layout/AppLayout.vue'
import { guardAPI } from './api'
import { policyAPI } from './policyApi'
import { analyzerAPI } from './analyzerApi'
import AnalyzerPanel from './components/AnalyzerPanel.vue'
import { GUARD_PLATFORMS } from './policyModel'
import type { PolicyDocument } from './policyTypes'
import type {
  ActionResult,
  ActionTarget,
  Overview,
  RequestPage,
  Runtime,
  TimeRange,
  TriggerFilters,
} from './types'
import {
  categoryClass,
  emptyFilters,
  formatTime,
  PLATFORMS,
  requestQuery,
  resolveTimeWindow,
} from './viewModel'
import PolicyCenterPanel from './components/PolicyCenterPanel.vue'
import OverviewCards from './components/OverviewCards.vue'
import TrendChart from './components/TrendChart.vue'
import TriggerFiltersPanel from './components/TriggerFilters.vue'
import TriggerTable from './components/TriggerTable.vue'
import TriggerDetailDrawer from './components/TriggerDetailDrawer.vue'
import RuntimeGovernancePanel from './components/RuntimeGovernancePanel.vue'
import GovernanceActionDialog from './components/GovernanceActionDialog.vue'
import TenantBadge from './components/TenantBadge.vue'
const { t, te, locale } = useI18n()
const tabs = ['overview', 'requests', 'runtime', 'policy', 'analyzer'] as const
const activeTab = ref<(typeof tabs)[number]>('overview')
const policySample = ref('')
const policyPlatform = ref<'anthropic' | 'openai' | 'antigravity'>('anthropic')
const policyVisited = ref(false)
const analyzerVisited = ref(false)
const pendingCount = ref(0)
const pendingController = new AbortController()
let pendingVersion = 0
async function refreshPendingCount() {
  const version = ++pendingVersion
  try {
    const result = await analyzerAPI.candidates('', 'pending', 200, 0, pendingController.signal)
    if (version === pendingVersion && !pendingController.signal.aborted) pendingCount.value = result.items.length
  } catch { /* Keep the last known badge; the approval panel handles read failures. */ }
}
watch(activeTab, value => {
  if (value === 'policy') policyVisited.value = true
  if (value === 'analyzer') analyzerVisited.value = true
})
const policyRefresh = ref(0)
function sandbox(sample: string, platform: string) { policySample.value = sample; if (['anthropic', 'openai', 'antigravity'].includes(platform)) policyPlatform.value = platform as typeof policyPlatform.value; activeTab.value = 'policy'; eventId.value = null }
const range = ref<TimeRange>('24h'),
  platform = ref('')
const window = ref(resolveTimeWindow(range.value))
const filters = ref(emptyFilters()),
  page = ref(1),
  pageSize = ref(20)
const overview = ref<Overview | null>(null),
  runtime = ref<Runtime | null>(null)
type GuardStatus = { enabled: boolean; platforms: Record<string, boolean> }
const policyStatus = ref<GuardStatus>()
const effectiveStatus = ref<Partial<GuardStatus>>()
const guardStatus = computed(() => ({
  enabled: effectiveStatus.value?.enabled ?? policyStatus.value?.enabled ?? true,
  platforms: effectiveStatus.value?.platforms ?? policyStatus.value?.platforms ?? {}
}))
let policyVersion = 0, effectiveVersion = 0
function policyLoaded(policy: PolicyDocument) {
  ++policyVersion
  policyStatus.value = { enabled: policy.enabled ?? true, platforms: Object.fromEntries(GUARD_PLATFORMS.map(p => [p, policy.platforms[p].enabled ?? true])) }
}
function runtimeLoaded(data: Runtime) {
  effectiveStatus.value = {
    ...effectiveStatus.value,
    ...(data.guard_enabled === undefined ? {} : { enabled: data.guard_enabled }),
    ...(data.platform_enabled === undefined ? {} : { platforms: data.platform_enabled })
  }
}
async function refreshEffectiveStatus() {
  const version = ++effectiveVersion
  try {
    const data = await guardAPI.getRuntime()
    if (version === effectiveVersion) runtimeLoaded(data)
  } catch { /* Retain the last actual state; policy is a fallback for legacy runtimes. */ }
}
function policyChanged(policy: PolicyDocument) {
  policyLoaded(policy)
  void refreshEffectiveStatus()
}
async function loadStatus(includeRuntime: boolean) {
  if (includeRuntime) void refreshEffectiveStatus()
  const version = ++policyVersion
  try {
    const policy = await policyAPI.getPolicy()
    if (version === policyVersion) policyLoaded(policy)
  } catch { /* Actual runtime status remains authoritative when policy reads fail. */ }
}
const disabledPlatforms = computed(() => GUARD_PLATFORMS.filter(p => guardStatus.value?.platforms[p] === false))
const bypassVisible = computed(() => guardStatus.value?.enabled === false || disabledPlatforms.value.length > 0)
const result = ref<RequestPage>({ items: [], total: 0, page: 1, page_size: 20, pages: 0 })
const loading = ref(false),
  error = ref(''),
  message = ref('')
const eventId = ref<string | null>(null),
  actionTarget = ref<ActionTarget | null>(null),
  detailRefresh = ref(0)
let currentRequest: AbortController | undefined
let poll: ReturnType<typeof setInterval> | undefined
let serial = 0
const label = (group: string, value: string) =>
  te(`admin.guard.${group}.${value}`) ? t(`admin.guard.${group}.${value}`) : value

async function loadActive() {
  currentRequest?.abort()
  const controller = new AbortController()
  currentRequest = controller
  const version = ++serial,
    tab = activeTab.value
  void loadStatus(tab !== 'runtime')
  if (tab === 'policy' || tab === 'analyzer') { loading.value = false; error.value = ''; return }
  loading.value = true
  error.value = ''
  if (tab === 'requests')
    result.value = { items: [], total: 0, page: page.value, page_size: pageSize.value, pages: 0 }
  try {
    if (tab === 'overview') {
      const data = await guardAPI.getOverview(
        { ...window.value, ...(platform.value ? { platform: platform.value } : {}) },
        controller.signal
      )
      if (version === serial) overview.value = data
    } else if (tab === 'requests') {
      const query = requestQuery(
        { ...filters.value, platform: platform.value },
        window.value,
        page.value,
        pageSize.value
      )
      const data = await guardAPI.listRequests(query, controller.signal)
      if (version === serial) result.value = data
    } else {
      const statusRevision = ++effectiveVersion
      const data = await guardAPI.getRuntime(controller.signal)
      if (version === serial) {
        runtime.value = data
        if (statusRevision === effectiveVersion) runtimeLoaded(data)
      }
    }
  } catch (err) {
    if (!controller.signal.aborted && version === serial) {
      error.value =
        err instanceof Error && err.message === 'invalid_id'
          ? t('admin.guard.invalidID')
          : t('admin.guard.loadFailed')
      if (tab === 'overview') overview.value = null
      else if (tab === 'runtime') runtime.value = null
      else result.value = { items: [], total: 0, page: page.value, page_size: pageSize.value, pages: 0 }
    }
  } finally {
    if (version === serial) loading.value = false
  }
}
function refresh() {
  if (activeTab.value === 'policy') policyRefresh.value++
  window.value = resolveTimeWindow(range.value)
}
function tabKeydown(event: KeyboardEvent, index: number) {
  if (event.altKey || event.ctrlKey || event.metaKey) return
  const offset = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0
  if (!offset && event.key !== 'Home' && event.key !== 'End') return
  event.preventDefault()
  const target =
    event.key === 'Home'
      ? 0
      : event.key === 'End'
        ? tabs.length - 1
        : (index + offset + tabs.length) % tabs.length
  activeTab.value = tabs[target]!
  document.getElementById(`guard-tab-${activeTab.value}`)?.focus()
}
watch(range, () => {
  page.value = 1
  refresh()
})
watch(platform, () => {
  page.value = 1
  filters.value = { ...filters.value, platform: platform.value }
})
watch(
  [activeTab, window, platform, filters, page, pageSize],
  () => {
    void loadActive()
  },
  { immediate: true }
)
function applyFilters(value: TriggerFilters) {
  filters.value = { ...value }
  platform.value = value.platform
  page.value = 1
}
function setPageSize(size: number) {
  pageSize.value = size
  page.value = 1
}
function filterCategory(category: string) {
  filters.value = { ...emptyFilters(), platform: platform.value, category }
  page.value = 1
  activeTab.value = 'requests'
}
function completed(result: ActionResult) {
  actionTarget.value = null
  message.value =
    result.account_schedulable === false
      ? t('admin.guard.releasedUnschedulable')
      : t('admin.guard.actionSucceeded')
  detailRefresh.value++
  refresh()
}
onMounted(() => {
  void refreshPendingCount()
  poll = setInterval(() => {
    if (activeTab.value === 'runtime' && !document.hidden && !loading.value && !actionTarget.value)
      void loadActive()
  }, 15000)
})
onBeforeUnmount(() => {
  currentRequest?.abort()
  pendingController.abort()
  ++pendingVersion
  ++effectiveVersion
  ++policyVersion
  if (poll) clearInterval(poll)
})
</script>
<template>
  <AppLayout>
    <div class="mx-auto max-w-[1700px] space-y-6 p-4 sm:p-6">
      <header class="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p class="text-xs font-semibold uppercase tracking-widest text-primary-600 dark:text-primary-400">
            {{ t('nav.securityAudit') }}
          </p>
          <h1 class="mt-1 text-2xl font-semibold text-gray-950 dark:text-white">
            {{ t('admin.guard.title') }}
          </h1>
          <p class="mt-2 max-w-3xl text-sm text-gray-500 dark:text-gray-400">
            {{ t('admin.guard.description') }}
          </p>
        </div>
        <div class="flex flex-wrap items-end gap-2">
          <label class="text-xs text-gray-600 dark:text-gray-300"
            >{{ t('admin.guard.timeRange')
            }}<select v-model="range" class="input mt-1 block" :aria-label="t('admin.guard.timeRange')">
              <option v-for="item in ['1h', '24h', '7d']" :key="item" :value="item">
                {{ t(`admin.guard.ranges.${item}`) }}
              </option>
            </select></label
          >
          <label class="text-xs text-gray-600 dark:text-gray-300"
            >{{ t('admin.guard.fields.platform')
            }}<select
              v-model="platform"
              class="input mt-1 block"
              :aria-label="t('admin.guard.globalPlatform')"
            >
              <option value="">{{ t('admin.guard.all') }}</option>
              <option v-for="item in PLATFORMS" :key="item" :value="item">
                {{ t(`admin.guard.platforms.${item}`) }}
              </option>
            </select></label
          >
          <button class="btn btn-secondary" :disabled="loading" @click="refresh">
            {{ t('admin.guard.refresh') }}
          </button>
        </div>
      </header>
      <div v-if="bypassVisible" role="status" data-test="bypass-banner" class="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-100">
        <p>{{ guardStatus?.enabled === false ? t('admin.guard.policy.globalBypassBanner') : t('admin.guard.policy.platformBypassBanner', { platforms: disabledPlatforms.map(p => t(`admin.guard.policy.${p}`)).join(', ') }) }}</p>
        <button class="btn btn-secondary btn-sm" data-test="bypass-policy" @click="activeTab = 'policy'">{{ t('admin.guard.tabs.policy') }}</button>
      </div>
      <div class="flex flex-wrap gap-2" role="tablist" :aria-label="t('admin.guard.title')">
        <button
          v-for="(tab, index) in tabs"
          :id="`guard-tab-${tab}`"
          :key="tab"
          class="btn"
          :class="activeTab === tab ? 'btn-primary' : 'btn-secondary'"
          role="tab"
          :tabindex="activeTab === tab ? 0 : -1"
          :aria-selected="activeTab === tab"
          :aria-controls="`guard-panel-${tab}`"
          @click="activeTab = tab"
          @keydown="tabKeydown($event, index)"
        >
          {{ t(`admin.guard.tabs.${tab}`) }}
          <span v-if="tab === 'analyzer' && pendingCount > 0" class="rounded-full bg-white/20 px-2 py-0.5 text-xs font-semibold ring-1 ring-current" data-test="analyzer-pending-count" :aria-label="t('admin.guard.analyzer.pendingCount', {count: pendingCount})">{{ pendingCount >= 200 ? '200+' : pendingCount }}</span>
        </button>
      </div>
      <p
        v-if="message"
        role="status"
        class="rounded-xl bg-emerald-50 p-3 text-sm text-emerald-800 dark:bg-emerald-950/30 dark:text-emerald-200"
      >
        {{ message }}
      </p>
      <div
        v-if="error"
        role="alert"
        class="rounded-xl bg-red-50 p-4 text-sm text-red-700 dark:bg-red-950/30 dark:text-red-300"
      >
        {{ error }}
        <button class="ml-2 underline" @click="loadActive">{{ t('admin.guard.retry') }}</button>
      </div>
      <p v-if="loading" role="status" class="text-sm text-gray-500 dark:text-gray-400">
        {{ t('admin.guard.loading') }}
      </p>
      <section
        v-if="activeTab === 'overview' && overview"
        id="guard-panel-overview"
        role="tabpanel"
        aria-labelledby="guard-tab-overview"
        class="space-y-5"
        :aria-busy="loading"
      >
        <p class="text-xs text-gray-500 dark:text-gray-400">
          {{ formatTime(overview.window.start_time, locale) }} —
          {{ formatTime(overview.window.end_time, locale) }} · {{ t('admin.guard.asOf') }}
          {{ formatTime(overview.as_of, locale) }}
        </p>
        <OverviewCards :kpis="overview.kpis" />
        <TrendChart :buckets="overview.trends" />
        <div class="grid gap-5 xl:grid-cols-3">
          <section class="card p-5">
            <h2 class="mb-4 font-semibold dark:text-white">{{ t('admin.guard.topTenants') }}</h2>
            <ol class="space-y-4">
              <li
                v-for="tenant in overview.top_tenants"
                :key="`${tenant.api_key_id}:${tenant.tenant_key}`"
                class="flex items-start justify-between gap-3 text-sm dark:text-gray-200"
              >
                <div class="min-w-0">
                  <button
                    class="break-all text-left text-primary-600 underline dark:text-primary-400"
                    :disabled="!tenant.latest_event_id"
                    @click="eventId = tenant.latest_event_id"
                  >
                    {{ tenant.tenant_label || tenant.tenant_key }}
                  </button>
                  <TenantBadge :trust="tenant.tenant_trust" />
                  <p class="mt-1 break-all text-xs text-gray-500 dark:text-gray-400">
                    {{ tenant.api_key_name || tenant.api_key_id }}
                  </p>
                </div>
                <span class="shrink-0 text-right tabular-nums"
                  >{{ tenant.triggered_requests }}
                  <p class="text-xs text-gray-500 dark:text-gray-400">
                    {{ t('admin.guard.blockedCount', { count: tenant.blocked_requests }) }}
                  </p></span
                >
              </li>
            </ol>
            <p v-if="!overview.top_tenants.length" class="text-sm text-gray-500 dark:text-gray-400">
              {{ t('admin.guard.empty') }}
            </p>
          </section>
          <section class="card p-5">
            <h2 class="mb-4 font-semibold dark:text-white">{{ t('admin.guard.topCategories') }}</h2>
            <ol class="space-y-3">
              <li
                v-for="item in overview.top_categories"
                :key="item.category"
                class="flex justify-between gap-2 text-sm dark:text-gray-200"
              >
                <button
                  class="rounded px-2 py-1 text-left text-xs"
                  :class="categoryClass(item.category)"
                  @click="filterCategory(item.category)"
                >
                  {{ label('categories', item.category) }}</button
                ><span class="tabular-nums">{{ item.count }}</span>
              </li>
            </ol>
            <p v-if="!overview.top_categories.length" class="text-sm text-gray-500 dark:text-gray-400">
              {{ t('admin.guard.empty') }}
            </p>
          </section>
          <section class="card p-5">
            <h2 class="mb-4 font-semibold dark:text-white">{{ t('admin.guard.topRules') }}</h2>
            <ol class="space-y-3">
              <li
                v-for="item in overview.top_rules"
                :key="item.rule_id"
                class="flex justify-between gap-3 text-sm dark:text-gray-200"
              >
                <span class="break-all font-mono text-xs">{{ item.rule_id }}</span
                ><span class="tabular-nums">{{ item.count }}</span>
              </li>
            </ol>
            <p v-if="!overview.top_rules.length" class="text-sm text-gray-500 dark:text-gray-400">
              {{ t('admin.guard.empty') }}
            </p>
          </section>
        </div>
        <section class="card p-5">
          <h2 class="mb-3 font-semibold dark:text-white">{{ t('admin.guard.runtime.title') }}</h2>
          <div class="grid grid-cols-2 gap-4 text-sm dark:text-gray-200 sm:grid-cols-4">
            <p v-for="(count, key) in overview.runtime_summary" :key="key">
              {{ t(`admin.guard.runtimeSummary.${key}`)
              }}<strong class="ml-2 tabular-nums">{{ count }}</strong>
            </p>
          </div>
          <button class="btn btn-secondary btn-sm mt-4" @click="activeTab = 'runtime'">
            {{ t('admin.guard.tabs.runtime') }}
          </button>
        </section>
      </section>
      <section
        v-if="activeTab === 'requests'"
        id="guard-panel-requests"
        role="tabpanel"
        aria-labelledby="guard-tab-requests"
        class="space-y-5"
      >
        <TriggerFiltersPanel :filters="filters" :loading="loading" @apply="applyFilters" />
        <TriggerTable
          :result="result"
          :loading="loading"
          @view="eventId = $event"
          @page="page = $event"
          @page-size="setPageSize"
        />
      </section>
      <section
        v-if="activeTab === 'runtime' && runtime"
        id="guard-panel-runtime"
        role="tabpanel"
        aria-labelledby="guard-tab-runtime"
        :aria-busy="loading"
      >
        <RuntimeGovernancePanel
          :runtime="runtime"
          :platform="platform"
          @action="actionTarget = $event"
          @view="eventId = $event"
        />
      </section>
      <section v-show="activeTab === 'policy'" id="guard-panel-policy" role="tabpanel" aria-labelledby="guard-tab-policy">
        <PolicyCenterPanel v-if="policyVisited" :active="activeTab === 'policy'" :sample="policySample" :sample-platform="policyPlatform" :refresh-token="policyRefresh" @policy="policyChanged" />
      </section>
      <section v-show="activeTab === 'analyzer'" id="guard-panel-analyzer" role="tabpanel" aria-labelledby="guard-tab-analyzer">
        <AnalyzerPanel v-if="analyzerVisited" :active="activeTab === 'analyzer'" @approved="policyRefresh++" @pending-count="refreshPendingCount" />
      </section>
    </div>
    <TriggerDetailDrawer
      :event-id="eventId"
      :refresh-token="detailRefresh"
      :suspended="!!actionTarget"
      @close="eventId = null"
      @view="eventId = $event"
      @action="actionTarget = $event"
      @sandbox="sandbox"
    />
    <GovernanceActionDialog
      :target="actionTarget"
      @close="actionTarget = null"
      @completed="completed"
      @stale="refresh"
    />
  </AppLayout>
</template>
