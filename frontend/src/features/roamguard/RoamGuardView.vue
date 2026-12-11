<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import AppLayout from '@/components/layout/AppLayout.vue'
import { roamGuardAPI } from './api'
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
const tabs = ['overview', 'requests', 'runtime', 'policy'] as const
const activeTab = ref<(typeof tabs)[number]>('overview')
const policySample = ref('')
const policyVisited = ref(false)
watch(activeTab, value => { if (value === 'policy') policyVisited.value = true })
const policyRefresh = ref(0)
function sandbox(sample: string) { policySample.value = sample; activeTab.value = 'policy'; eventId.value = null }
const range = ref<TimeRange>('24h'),
  platform = ref('')
const window = ref(resolveTimeWindow(range.value))
const filters = ref(emptyFilters()),
  page = ref(1),
  pageSize = ref(20)
const overview = ref<Overview | null>(null),
  runtime = ref<Runtime | null>(null)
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
  te(`admin.roamGuard.${group}.${value}`) ? t(`admin.roamGuard.${group}.${value}`) : value

async function loadActive() {
  currentRequest?.abort()
  const controller = new AbortController()
  currentRequest = controller
  const version = ++serial,
    tab = activeTab.value
  if (tab === 'policy') { loading.value = false; error.value = ''; return }
  loading.value = true
  error.value = ''
  if (tab === 'requests')
    result.value = { items: [], total: 0, page: page.value, page_size: pageSize.value, pages: 0 }
  try {
    if (tab === 'overview') {
      const data = await roamGuardAPI.getOverview(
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
      const data = await roamGuardAPI.listRequests(query, controller.signal)
      if (version === serial) result.value = data
    } else {
      const data = await roamGuardAPI.getRuntime(controller.signal)
      if (version === serial) runtime.value = data
    }
  } catch (err) {
    if (!controller.signal.aborted && version === serial) {
      error.value =
        err instanceof Error && err.message === 'invalid_id'
          ? t('admin.roamGuard.invalidID')
          : t('admin.roamGuard.loadFailed')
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
  document.getElementById(`roamguard-tab-${activeTab.value}`)?.focus()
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
      ? t('admin.roamGuard.releasedUnschedulable')
      : t('admin.roamGuard.actionSucceeded')
  detailRefresh.value++
  refresh()
}
onMounted(() => {
  poll = setInterval(() => {
    if (activeTab.value === 'runtime' && !document.hidden && !loading.value && !actionTarget.value)
      void loadActive()
  }, 15000)
})
onBeforeUnmount(() => {
  currentRequest?.abort()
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
            {{ t('admin.roamGuard.title') }}
          </h1>
          <p class="mt-2 max-w-3xl text-sm text-gray-500 dark:text-gray-400">
            {{ t('admin.roamGuard.description') }}
          </p>
        </div>
        <div class="flex flex-wrap items-end gap-2">
          <label class="text-xs text-gray-600 dark:text-gray-300"
            >{{ t('admin.roamGuard.timeRange')
            }}<select v-model="range" class="input mt-1 block" :aria-label="t('admin.roamGuard.timeRange')">
              <option v-for="item in ['1h', '24h', '7d']" :key="item" :value="item">
                {{ t(`admin.roamGuard.ranges.${item}`) }}
              </option>
            </select></label
          >
          <label class="text-xs text-gray-600 dark:text-gray-300"
            >{{ t('admin.roamGuard.fields.platform')
            }}<select
              v-model="platform"
              class="input mt-1 block"
              :aria-label="t('admin.roamGuard.globalPlatform')"
            >
              <option value="">{{ t('admin.roamGuard.all') }}</option>
              <option v-for="item in PLATFORMS" :key="item" :value="item">
                {{ t(`admin.roamGuard.platforms.${item}`) }}
              </option>
            </select></label
          >
          <button class="btn btn-secondary" :disabled="loading" @click="refresh">
            {{ t('admin.roamGuard.refresh') }}
          </button>
        </div>
      </header>
      <div class="flex flex-wrap gap-2" role="tablist" :aria-label="t('admin.roamGuard.title')">
        <button
          v-for="(tab, index) in tabs"
          :id="`roamguard-tab-${tab}`"
          :key="tab"
          class="btn"
          :class="activeTab === tab ? 'btn-primary' : 'btn-secondary'"
          role="tab"
          :tabindex="activeTab === tab ? 0 : -1"
          :aria-selected="activeTab === tab"
          :aria-controls="`roamguard-panel-${tab}`"
          @click="activeTab = tab"
          @keydown="tabKeydown($event, index)"
        >
          {{ t(`admin.roamGuard.tabs.${tab}`) }}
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
        <button class="ml-2 underline" @click="loadActive">{{ t('admin.roamGuard.retry') }}</button>
      </div>
      <p v-if="loading" role="status" class="text-sm text-gray-500 dark:text-gray-400">
        {{ t('admin.roamGuard.loading') }}
      </p>
      <section
        v-if="activeTab === 'overview' && overview"
        id="roamguard-panel-overview"
        role="tabpanel"
        aria-labelledby="roamguard-tab-overview"
        class="space-y-5"
        :aria-busy="loading"
      >
        <p class="text-xs text-gray-500 dark:text-gray-400">
          {{ formatTime(overview.window.start_time, locale) }} —
          {{ formatTime(overview.window.end_time, locale) }} · {{ t('admin.roamGuard.asOf') }}
          {{ formatTime(overview.as_of, locale) }}
        </p>
        <OverviewCards :kpis="overview.kpis" />
        <TrendChart :buckets="overview.trends" />
        <div class="grid gap-5 xl:grid-cols-3">
          <section class="card p-5">
            <h2 class="mb-4 font-semibold dark:text-white">{{ t('admin.roamGuard.topTenants') }}</h2>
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
                    {{ t('admin.roamGuard.blockedCount', { count: tenant.blocked_requests }) }}
                  </p></span
                >
              </li>
            </ol>
            <p v-if="!overview.top_tenants.length" class="text-sm text-gray-500 dark:text-gray-400">
              {{ t('admin.roamGuard.empty') }}
            </p>
          </section>
          <section class="card p-5">
            <h2 class="mb-4 font-semibold dark:text-white">{{ t('admin.roamGuard.topCategories') }}</h2>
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
              {{ t('admin.roamGuard.empty') }}
            </p>
          </section>
          <section class="card p-5">
            <h2 class="mb-4 font-semibold dark:text-white">{{ t('admin.roamGuard.topRules') }}</h2>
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
              {{ t('admin.roamGuard.empty') }}
            </p>
          </section>
        </div>
        <section class="card p-5">
          <h2 class="mb-3 font-semibold dark:text-white">{{ t('admin.roamGuard.runtime.title') }}</h2>
          <div class="grid grid-cols-2 gap-4 text-sm dark:text-gray-200 sm:grid-cols-4">
            <p v-for="(count, key) in overview.runtime_summary" :key="key">
              {{ t(`admin.roamGuard.runtimeSummary.${key}`)
              }}<strong class="ml-2 tabular-nums">{{ count }}</strong>
            </p>
          </div>
          <button class="btn btn-secondary btn-sm mt-4" @click="activeTab = 'runtime'">
            {{ t('admin.roamGuard.tabs.runtime') }}
          </button>
        </section>
      </section>
      <section
        v-if="activeTab === 'requests'"
        id="roamguard-panel-requests"
        role="tabpanel"
        aria-labelledby="roamguard-tab-requests"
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
        id="roamguard-panel-runtime"
        role="tabpanel"
        aria-labelledby="roamguard-tab-runtime"
        :aria-busy="loading"
      >
        <RuntimeGovernancePanel
          :runtime="runtime"
          :platform="platform"
          @action="actionTarget = $event"
          @view="eventId = $event"
        />
      </section>
      <section v-show="activeTab === 'policy'" id="roamguard-panel-policy" role="tabpanel" aria-labelledby="roamguard-tab-policy">
        <PolicyCenterPanel v-if="policyVisited" :sample="policySample" :refresh-token="policyRefresh" />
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
