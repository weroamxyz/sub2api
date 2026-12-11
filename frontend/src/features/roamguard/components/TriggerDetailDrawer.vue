<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { roamGuardAPI } from '../api'
import { lockBodyScroll } from '../overlay'
import type { ActionKind, ActionTarget, EventDetail, Evidence } from '../types'
import { categoryClass, formatTime, resolveAction, safeJSON } from '../viewModel'
import TenantBadge from './TenantBadge.vue'
const props = defineProps<{ eventId: string | null; refreshToken?: number; suspended?: boolean }>()
const emit = defineEmits<{ close: []; view: [id: string]; action: [target: ActionTarget]; sandbox: [sample: string] }>()
const { t, te, locale } = useI18n()
const detail = ref<EventDetail | null>(null)
const evidence = ref<Evidence | null>(null)
const loading = ref(false),
  evidenceLoading = ref(false),
  actionLoading = ref(false)
const error = ref(''),
  evidenceError = ref(''),
  actionError = ref('')
const retry = ref(0)
const panel = ref<HTMLElement>()
let previousFocus: HTMLElement | null = null
let releaseScrollLock: (() => void) | undefined
let controller: AbortController | undefined
const event = computed(() => detail.value?.event)
const evidenceResponseAvailable = computed(
  () =>
    !evidence.value ||
    (evidence.value.evidence_status === 'available' &&
      (!evidence.value.expires_at || Date.parse(evidence.value.expires_at) > Date.now()))
)
const snapshot = computed(() =>
  evidenceAvailable.value && evidenceResponseAvailable.value ? evidence.value?.snapshot : null
)
const parentID = computed(
  () => snapshot.value?.trigger?.taint?.parent_event_id || event.value?.parent_event_id
)
const identityFields = [
  'event_id',
  'logical_request_id',
  'provider_request_id',
  'occurred_at',
  'platform',
  'inbound_protocol',
  'request_path',
  'model',
  'api_key_id',
  'api_key_name',
  'tenant_key',
  'tenant_source',
  'account_id',
  'account_name',
  'proxy_id',
  'proxy_name',
  'egress_mode',
  'stage',
  'signal_source',
  'provider_reason',
  'severity',
  'decision',
  'action_status',
  'http_status_upstream',
  'http_status_client',
  'stop_reason',
  'effective_until',
  'no_replay',
] as const
const evidenceAvailable = computed(() => {
  const meta = detail.value?.evidence_meta
  return meta?.status === 'available' && (!meta.expires_at || Date.parse(meta.expires_at) > Date.now())
})
const label = (group: string, value: string) =>
  te(`admin.roamGuard.${group}.${value}`) ? t(`admin.roamGuard.${group}.${value}`) : value

async function loadEvidence(signal = controller?.signal) {
  const id = props.eventId
  if (!id || !evidenceAvailable.value || evidenceLoading.value) return
  evidenceLoading.value = true
  evidenceError.value = ''
  try {
    const result = await roamGuardAPI.getEvidence(id, signal)
    if (!signal?.aborted && props.eventId === id) evidence.value = result
  } catch {
    if (!signal?.aborted && props.eventId === id) evidenceError.value = t('admin.roamGuard.evidenceFailed')
  } finally {
    if (!signal?.aborted && props.eventId === id) evidenceLoading.value = false
  }
}
watch(
  () => [props.eventId, props.refreshToken, retry.value] as const,
  async ([id], _old, onCleanup) => {
    controller?.abort()
    controller = new AbortController()
    const current = controller
    onCleanup(() => current.abort())
    detail.value = null
    evidence.value = null
    error.value = ''
    evidenceError.value = ''
    actionError.value = ''
    loading.value = !!id
    evidenceLoading.value = false
    actionLoading.value = false
    if (!id) return
    try {
      const result = await roamGuardAPI.getEvent(id, current.signal)
      if (current.signal.aborted) return
      detail.value = result
      if (evidenceAvailable.value) void loadEvidence(current.signal)
    } catch {
      if (!current.signal.aborted) error.value = t('admin.roamGuard.detailFailed')
    } finally {
      if (!current.signal.aborted) loading.value = false
    }
  },
  { immediate: true }
)
watch(
  () => !!props.eventId,
  async (open) => {
    if (open) {
      previousFocus = document.activeElement as HTMLElement
      releaseScrollLock ??= lockBodyScroll()
      await nextTick()
      panel.value?.focus()
    } else {
      releaseScrollLock?.()
      releaseScrollLock = undefined
      previousFocus?.focus()
    }
  },
  { immediate: true }
)
async function requestAction(kind: ActionKind, id: string) {
  if (actionLoading.value) return
  actionLoading.value = true
  actionError.value = ''
  const eventId = props.eventId,
    signal = controller?.signal
  try {
    // Detail events do not carry mutation versions. Resolve the current runtime record.
    const runtime = await roamGuardAPI.getRuntime(signal)
    if (signal?.aborted || eventId !== props.eventId) return
    const target = resolveAction(runtime, kind, id)
    if (target) emit('action', target)
    else actionError.value = t('admin.roamGuard.actionInactive')
  } catch {
    if (!signal?.aborted) actionError.value = t('admin.roamGuard.actionFailed')
  } finally {
    if (!signal?.aborted) actionLoading.value = false
  }
}
function keydown(key: KeyboardEvent) {
  if (!props.eventId || props.suspended) return
  if (key.key === 'Escape') {
    key.preventDefault()
    emit('close')
  }
  if (key.key === 'Tab') {
    const nodes = panel.value?.querySelectorAll<HTMLElement>(
      'button:not(:disabled),a[href],input,select,textarea,[tabindex="0"]'
    )
    if (!nodes?.length) {
      key.preventDefault()
      return
    }
    const first = nodes[0],
      last = nodes[nodes.length - 1]
    if (key.shiftKey && (document.activeElement === first || document.activeElement === panel.value)) {
      key.preventDefault()
      last.focus()
    } else if (!key.shiftKey && (document.activeElement === last || document.activeElement === panel.value)) {
      key.preventDefault()
      first.focus()
    }
  }
}
onMounted(() => document.addEventListener('keydown', keydown))
onBeforeUnmount(() => {
  controller?.abort()
  document.removeEventListener('keydown', keydown)
  if (props.eventId) {
    releaseScrollLock?.()
    previousFocus?.focus()
  }
})
</script>
<template>
  <Teleport to="body">
    <Transition name="roamguard-drawer">
      <div
        v-if="eventId"
        class="fixed inset-0 z-[60] bg-black/40"
        data-test="drawer-overlay"
        @click.self="!suspended && emit('close')"
      >
        <section
          ref="panel"
          role="dialog"
          aria-modal="true"
          aria-labelledby="roamguard-detail-title"
          tabindex="-1"
          class="absolute inset-y-0 right-0 flex w-full max-w-3xl flex-col bg-white shadow-2xl outline-none dark:bg-dark-900 dark:text-gray-100"
          data-test="detail-drawer"
        >
          <header
            class="flex shrink-0 items-center justify-between gap-3 border-b border-gray-200 px-6 py-5 dark:border-dark-700"
          >
            <div>
              <h2 id="roamguard-detail-title" class="text-lg font-semibold">
                {{ t('admin.roamGuard.detailTitle') }}
              </h2>
              <p class="mt-1 break-all font-mono text-xs text-gray-500 dark:text-gray-400">{{ eventId }}</p>
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :aria-label="t('admin.roamGuard.close')"
              @click="emit('close')"
            >
              {{ t('admin.roamGuard.close') }}
            </button>
          </header>
          <div class="flex-1 space-y-6 overflow-y-auto p-6">
            <p v-if="loading" role="status">{{ t('admin.roamGuard.loading') }}</p>
            <div v-if="error" role="alert" class="text-red-600 dark:text-red-300">
              {{ error }} <button class="underline" @click="retry++">{{ t('admin.roamGuard.retry') }}</button>
            </div>
            <template v-if="detail && event">
              <section>
                <h3 class="font-semibold">{{ t('admin.roamGuard.attribution') }}</h3>
                <p class="my-3 flex items-center gap-2">
                  {{ event.tenant_label }} <TenantBadge :trust="event.tenant_trust" />
                </p>
                <dl
                  class="grid grid-cols-1 gap-3 rounded-xl bg-gray-50 p-4 text-xs dark:bg-dark-800 sm:grid-cols-2"
                >
                  <div v-for="field in identityFields" :key="field">
                    <dt class="text-gray-500 dark:text-gray-400">
                      {{ t(`admin.roamGuard.fields.${field}`) }}
                    </dt>
                    <dd class="mt-1 whitespace-pre-wrap break-all">
                      {{ event[field] == null ? '—' : String(event[field]) }}
                    </dd>
                  </div>
                </dl>
              </section>
              <section class="space-y-3">
                <h3 class="font-semibold">{{ t('admin.roamGuard.whyTriggered') }}</h3>
                <span class="inline-block rounded px-2 py-1 text-xs" :class="categoryClass(event.category)">{{
                  label('categories', event.category)
                }}</span>
                <p class="whitespace-pre-wrap break-words text-sm">{{ event.summary }}</p>
                <p v-if="detail.threshold" class="rounded-lg bg-amber-50 p-3 text-sm dark:bg-amber-950/30">
                  {{
                    t('admin.roamGuard.threshold', {
                      observed: detail.threshold.observed_count,
                      limit: detail.threshold.limit,
                      seconds: detail.threshold.window_seconds,
                    })
                  }}
                </p>
                <p class="break-all text-xs">
                  {{ t('admin.roamGuard.topRules') }}:
                  {{ (event.rule_ids || snapshot?.trigger?.rule_ids || []).join(', ') || '—' }}
                </p>
                <button
                  v-if="parentID"
                  class="break-all text-sm text-primary-600 underline dark:text-primary-400"
                  @click="emit('view', parentID)"
                >
                  {{ t('admin.roamGuard.parentEvent') }}: {{ parentID }}
                </button>
              </section>
              <section class="space-y-3">
                <h3 class="font-semibold">{{ t('admin.roamGuard.evidence') }}</h3>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                  {{ evidence?.evidence_status || detail.evidence_meta.status }} ·
                  {{ t('admin.roamGuard.expires') }}
                  {{ formatTime(evidence?.expires_at || detail.evidence_meta.expires_at, locale) }}
                </p>
                <p
                  v-if="!evidenceAvailable || !evidenceResponseAvailable"
                  class="text-sm text-amber-700 dark:text-amber-300"
                >
                  {{ t('admin.roamGuard.evidenceUnavailable') }}
                </p>
                <p v-if="evidenceLoading" role="status">{{ t('admin.roamGuard.loading') }}</p>
                <div v-if="evidenceError" role="alert" class="text-sm text-red-600 dark:text-red-300">
                  {{ evidenceError }}
                  <button class="underline" @click="loadEvidence()">{{ t('admin.roamGuard.retry') }}</button>
                </div>
                <template v-if="snapshot">
                  <p
                    v-if="snapshot.trigger?.similarity"
                    class="rounded-lg bg-violet-50 p-3 text-sm dark:bg-violet-950/30"
                  >
                    {{
                      t('admin.roamGuard.similarity', {
                        count: snapshot.trigger.similarity.near_template_count,
                        samples: snapshot.trigger.similarity.comparable_samples,
                        seconds: snapshot.trigger.similarity.window_seconds,
                        rpm: snapshot.trigger.similarity.rpm,
                      })
                    }}
                  </p>
                  <p v-if="snapshot.trigger" class="break-all text-xs">
                    {{ snapshot.trigger.reason_code }} · {{ t('admin.roamGuard.matchedLineage') }}:
                    {{
                      snapshot.trigger.taint?.matched_lineage
                        ? t('admin.roamGuard.yes')
                        : t('admin.roamGuard.no')
                    }}
                  </p>
                  <h4 class="text-sm font-medium">{{ t('admin.roamGuard.matchedSpans') }}</h4>
                  <ul class="space-y-2">
                    <li
                      v-for="(span, index) in snapshot.request?.matched_spans || []"
                      :key="index"
                      class="rounded-lg border border-gray-200 p-3 text-xs dark:border-dark-700"
                    >
                      <p>{{ span.rule_id }} · {{ span.source }} · #{{ span.message_index }}</p>
                      <pre class="mt-2 whitespace-pre-wrap break-words font-sans">{{
                        span.excerpt_redacted
                      }}</pre>
                    </li>
                  </ul>
                  <button v-if="snapshot.request?.last_user_turn?.text_preview" class="btn btn-secondary btn-sm" @click="emit('sandbox', snapshot.request.last_user_turn.text_preview)">{{ t('admin.roamGuard.policy.sendToSandbox') }}</button>
                  <h4 class="text-sm font-medium">{{ t('admin.roamGuard.lastInput') }}</h4>
                  <pre
                    class="rounded-xl bg-gray-50 p-4 text-sm dark:bg-dark-800"
                    style="white-space: pre-wrap; overflow-wrap: anywhere"
                    >{{ snapshot.request?.last_user_turn?.text_preview || '—' }}</pre
                  >
                  <p
                    v-if="snapshot.request?.last_user_turn?.truncated"
                    class="text-xs text-amber-700 dark:text-amber-300"
                  >
                    {{ t('admin.roamGuard.truncated') }}
                  </p>
                  <h4 class="text-sm font-medium">{{ t('admin.roamGuard.context') }}</h4>
                  <pre
                    class="whitespace-pre-wrap break-all rounded-xl bg-gray-50 p-4 text-xs dark:bg-dark-800"
                    >{{ safeJSON(snapshot.request?.context) }}</pre
                  >
                  <h4 class="text-sm font-medium">{{ t('admin.roamGuard.refusal') }}</h4>
                  <pre
                    class="whitespace-pre-wrap break-words rounded-xl bg-red-50 p-4 text-sm dark:bg-red-950/30"
                    >{{ snapshot.upstream?.refusal_preview || '—' }}</pre
                  >
                  <h4 class="text-sm font-medium">{{ t('admin.roamGuard.stopDetails') }}</h4>
                  <pre
                    class="whitespace-pre-wrap break-all rounded-xl bg-gray-50 p-4 text-xs dark:bg-dark-800"
                    data-test="stop-details"
                    >{{ safeJSON(snapshot.upstream) }}</pre
                  >
                  <p class="break-all text-xs text-gray-500 dark:text-gray-400">
                    {{ t('admin.roamGuard.capture') }}: {{ safeJSON(snapshot.capture) }}
                  </p>
                </template>
              </section>
              <section>
                <h3 class="mb-3 font-semibold">{{ t('admin.roamGuard.timeline') }}</h3>
                <ol class="space-y-3 border-l-2 border-primary-200 pl-4 dark:border-primary-900">
                  <li v-for="item in detail.timeline" :key="item.event_id" class="text-xs">
                    <button
                      class="text-primary-600 underline dark:text-primary-400"
                      @click="emit('view', item.event_id)"
                    >
                      {{ formatTime(item.occurred_at, locale) }}
                    </button>
                    <p class="mt-1">
                      {{ label('stages', item.stage) }} · {{ label('categories', item.category) }} ·
                      {{ label('decisions', item.decision) }}
                    </p>
                    <p class="mt-1 break-words">{{ item.summary }}</p>
                  </li>
                </ol>
                <p v-if="!detail.timeline.length" class="mt-2 text-xs text-gray-500 dark:text-gray-400">
                  {{ t('admin.roamGuard.empty') }}
                </p>
              </section>
              <section class="border-t border-gray-200 pt-5 dark:border-dark-700">
                <h3 class="mb-3 font-semibold">{{ t('admin.roamGuard.governance') }}</h3>
                <p v-if="actionError" role="alert" class="mb-3 text-sm text-red-600 dark:text-red-300">
                  {{ actionError }}
                </p>
                <div class="flex flex-wrap gap-2">
                  <button
                    v-if="event.deny_id"
                    class="btn btn-secondary btn-sm"
                    :disabled="actionLoading"
                    @click="requestAction('deny', event.deny_id)"
                  >
                    {{ t('admin.roamGuard.actions.deny') }}</button
                  ><button
                    v-if="event.taint_id"
                    class="btn btn-secondary btn-sm"
                    :disabled="actionLoading"
                    @click="requestAction('taint', event.taint_id)"
                  >
                    {{ t('admin.roamGuard.actions.taint') }}</button
                  ><button
                    v-if="event.quarantine_id"
                    class="btn btn-secondary btn-sm"
                    :disabled="actionLoading"
                    @click="requestAction('quarantine', event.quarantine_id)"
                  >
                    {{ t('admin.roamGuard.actions.quarantine') }}
                  </button>
                </div>
                <p
                  v-if="!event.deny_id && !event.taint_id && !event.quarantine_id"
                  class="text-xs text-gray-500 dark:text-gray-400"
                >
                  {{ t('admin.roamGuard.noActions') }}
                </p>
              </section>
            </template>
          </div>
        </section>
      </div>
    </Transition>
  </Teleport>
</template>
<style scoped>
.roamguard-drawer-enter-active,
.roamguard-drawer-leave-active {
  transition: opacity 0.18s ease;
}
.roamguard-drawer-enter-active section,
.roamguard-drawer-leave-active section {
  transition: transform 0.18s ease;
}
.roamguard-drawer-enter-from,
.roamguard-drawer-leave-to {
  opacity: 0;
}
.roamguard-drawer-enter-from section,
.roamguard-drawer-leave-to section {
  transform: translateX(100%);
}
@media (prefers-reduced-motion: reduce) {
  .roamguard-drawer-enter-active,
  .roamguard-drawer-leave-active,
  .roamguard-drawer-enter-active section,
  .roamguard-drawer-leave-active section {
    transition: none;
  }
}
</style>
