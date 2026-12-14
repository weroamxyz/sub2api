<script setup lang="ts">
import { ref, watch, onBeforeUnmount } from 'vue'
import { GUARD_PLATFORMS } from '../policyModel'
import { guardAPI } from '../api'
import { useI18n } from 'vue-i18n'
import type { ActionTarget, Runtime, RefusalFingerprint } from '../types'
import { categoryClass, formatTime, resolveAction } from '../viewModel'
import TenantBadge from './TenantBadge.vue'
const props = defineProps<{ runtime: Runtime; platform?: string }>()
const emit = defineEmits<{ action: [target: ActionTarget]; view: [id: string] }>()
const { t, te, locale } = useI18n()
function action(kind: ActionTarget['kind'], id: string) {
  const target = resolveAction(props.runtime, kind, id)
  if (target) emit('action', target)
}
const fingerprints = ref<RefusalFingerprint[]>([])
const fingerprintLoading = ref(false)
const fingerprintError = ref(false)
let fingerprintRequest: AbortController | undefined
async function loadFingerprints(reset = false) {
 fingerprintRequest?.abort()
 const controller = new AbortController()
 fingerprintRequest = controller
 if (reset) {
  fingerprintLoading.value = true
  fingerprints.value = []
 }
 fingerprintError.value = false
 try {
  const data = await guardAPI.listFingerprints(props.platform || undefined, undefined, controller.signal)
  if (!controller.signal.aborted) fingerprints.value = data.items
 } catch { if (!controller.signal.aborted) fingerprintError.value = true }
 finally { if (!controller.signal.aborted) fingerprintLoading.value = false }
}
watch(() => [props.platform, props.runtime] as const, ([platform], previous) => {
 void loadFingerprints(!previous || platform !== previous[0])
}, {immediate:true})
onBeforeUnmount(() => fingerprintRequest?.abort())
function fingerprintAction(fp: RefusalFingerprint, kind: 'fingerprint_block' | 'fingerprint_dismiss') {
 emit('action', {kind, id:fp.fingerprint_id, version:fp.version, label:fp.sample_excerpt})
}
function staleInflight(lastActivity: string, inflight: number) {
  return inflight > 0 && Date.parse(props.runtime.as_of) - Date.parse(lastActivity) >= 10 * 60_000
}
const category = (value: string) =>
  te(`admin.guard.categories.${value}`) ? t(`admin.guard.categories.${value}`) : value
</script>
<template>
  <div class="space-y-5 text-sm text-gray-800 dark:text-gray-200">
    <section class="card p-5">
      <h2 class="text-lg font-semibold">{{ t('admin.guard.runtime.title') }}</h2>
      <p class="mt-2 text-gray-600 dark:text-gray-400">
        {{ runtime.lease_mode }} ·
        {{
          t('admin.guard.runtime.ttls', {
            idle: runtime.idle_ttl_seconds,
            reclaim: runtime.reclaim_idle_seconds,
          })
        }}
      </p>
      <div class="mt-3 flex flex-wrap gap-2" data-test="lease-mode-summary">
        <span v-for="p in GUARD_PLATFORMS.filter(p => !platform || platform === p)" :key="p" class="rounded-full bg-gray-100 px-3 py-1 text-xs dark:bg-dark-700">
          {{ t(`admin.guard.policy.${p}`) }} · {{ t(`admin.guard.policy.${runtime.platform_enabled?.[p] === false || runtime.guard_enabled === false ? 'bypass' : runtime.exclusive_lease?.[p] === false ? 'sharedMode' : 'exclusiveMode'}`) }}
        </span>
      </div>
      <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
        {{ t('admin.guard.runtime.liveHint') }} · {{ formatTime(runtime.as_of, locale) }}
      </p>
    </section>
    <section class="card overflow-hidden">
      <h3 class="p-5 font-semibold">
        {{ t('admin.guard.runtime.leases') }} ({{
          runtime.leases.filter((item) => !platform || item.platform === platform).length
        }})
      </h3>
      <div class="overflow-x-auto">
        <table class="w-full min-w-[760px] text-left text-xs">
          <thead class="bg-gray-50 dark:bg-dark-800">
            <tr>
              <th
                v-for="field in [
                  'account_id',
                  'tenant_key',
                  'inflight',
                  'last_activity_at',
                  'idle_expires_at',
                  'reclaimable',
                  'actions',
                ]"
                :key="field"
                scope="col"
                class="whitespace-nowrap p-4"
              >
                {{ t(`admin.guard.fields.${field}`) }}
              </th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-dark-700">
            <tr
              v-for="lease in runtime.leases.filter((item) => !platform || item.platform === platform)"
              :key="`${lease.account_id}:${lease.tenant_key}`"
            >
              <td class="p-4">
                {{ lease.account_name || lease.account_id }}
                <p>{{ lease.platform }}</p>
              </td>
              <td class="max-w-xs break-all p-4">
                {{ lease.tenant_label || lease.tenant_key }} <TenantBadge :trust="lease.tenant_trust" />
              </td>
              <td class="p-4 tabular-nums">
                {{ lease.inflight }}
                <span
                  v-if="staleInflight(lease.last_activity_at, lease.inflight)"
                  data-test="stale-inflight"
                  class="mt-1 block rounded bg-amber-100 px-2 py-1 text-amber-800 dark:bg-amber-950 dark:text-amber-200"
                >{{ t('admin.guard.runtime.staleInflight') }}</span>
              </td>
              <td class="p-4">
                {{ formatTime(lease.last_activity_at, locale) }}
                <p class="mt-1 text-gray-500">
                  {{ t('admin.guard.fields.acquired_at') }}: {{ formatTime(lease.acquired_at, locale) }}
                </p>
              </td>
              <td class="p-4">{{ formatTime(lease.idle_expires_at, locale) }}</td>
              <td class="p-4">
                {{ lease.reclaimable ? t('admin.guard.yes') : t('admin.guard.no') }}
              </td>
              <td class="p-4">
                <button
                  class="btn btn-secondary btn-sm"
                  data-test="release-lease"
                  @click="action('lease', String(lease.account_id))"
                >{{ t('admin.guard.actions.lease') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p
        v-if="!runtime.leases.some((item) => !platform || item.platform === platform)"
        class="p-5 text-gray-500 dark:text-gray-400"
      >
        {{ t('admin.guard.empty') }}
      </p>
    </section>
    <section class="card p-5">
      <h3 class="mb-3 font-semibold">{{ t('admin.guard.runtime.denies') }}</h3>
      <ul class="divide-y divide-gray-100 dark:divide-dark-700">
        <li
          v-for="item in runtime.denies"
          :key="item.deny_id"
          class="flex flex-wrap items-start justify-between gap-3 py-4"
        >
          <div class="min-w-0">
            <p class="break-all font-medium">
              {{ item.tenant_label || item.tenant_key }} <TenantBadge :trust="item.tenant_trust" />
            </p>
            <p class="mt-1 break-all text-xs">
              {{ t('admin.guard.fields.api_key_id') }}: {{ item.api_key_id }} · {{ item.status }} · v{{
                item.version
              }}
              · {{ formatTime(item.expires_at, locale) }}
            </p>
            <span class="mt-1 inline-block rounded px-2 py-1 text-xs" :class="categoryClass(item.category)">{{
              category(item.category)
            }}</span>
            <p class="mt-1 whitespace-pre-wrap break-words">{{ item.reason }}</p>
            <button
              v-if="item.source_event_id"
              class="mt-2 text-primary-600 underline dark:text-primary-400"
              @click="emit('view', item.source_event_id)"
            >
              {{ t('admin.guard.sourceEvent') }}
            </button>
          </div>
          <button
            class="btn btn-secondary btn-sm"
            :disabled="item.status !== 'active'"
            @click="action('deny', item.deny_id)"
          >
            {{ t('admin.guard.actions.deny') }}
          </button>
        </li>
      </ul>
      <p v-if="!runtime.denies.length" class="text-gray-500 dark:text-gray-400">
        {{ t('admin.guard.empty') }}
      </p>
    </section>
    <section class="card p-5">
      <h3 class="mb-3 font-semibold">{{ t('admin.guard.runtime.taints') }}</h3>
      <ul class="divide-y divide-gray-100 dark:divide-dark-700">
        <li
          v-for="item in runtime.taints"
          :key="item.taint_id"
          class="flex flex-wrap items-start justify-between gap-3 py-4"
        >
          <div>
            <p class="break-all font-medium">{{ item.tenant_label || item.tenant_key }}</p>
            <p class="mt-1 text-xs">
              {{ t('admin.guard.fields.api_key_id') }}: {{ item.api_key_id }} · {{ item.status }} · v{{
                item.version
              }}
              · {{ formatTime(item.expires_at, locale) }}
            </p>
            <span class="mt-1 inline-block rounded px-2 py-1 text-xs" :class="categoryClass(item.category)">{{
              category(item.category)
            }}</span
            ><button
              v-if="item.parent_event_id"
              class="ml-3 text-primary-600 underline dark:text-primary-400"
              @click="emit('view', item.parent_event_id)"
            >
              {{ t('admin.guard.parentEvent') }}
            </button>
          </div>
          <button
            class="btn btn-secondary btn-sm"
            :disabled="item.status !== 'active'"
            @click="action('taint', item.taint_id)"
          >
            {{ t('admin.guard.actions.taint') }}
          </button>
        </li>
      </ul>
      <p v-if="!runtime.taints.length" class="text-gray-500 dark:text-gray-400">
        {{ t('admin.guard.empty') }}
      </p>
    </section>
    <section class="card p-5">
      <h3 class="mb-3 font-semibold">{{ t('admin.guard.runtime.quarantines') }}</h3>
      <ul class="divide-y divide-gray-100 dark:divide-dark-700">
        <li
          v-for="item in runtime.quarantines.filter((item) => !platform || item.platform === platform)"
          :key="item.quarantine_id"
          class="flex flex-wrap items-start justify-between gap-3 py-4"
        >
          <div>
            <p class="font-medium">{{ item.account_name || item.account_id }} · {{ item.platform }}</p>
            <p class="mt-1 text-xs">
              {{ item.status }} · v{{ item.version }} · {{ formatTime(item.created_at, locale) }}
            </p>
            <p class="mt-1 whitespace-pre-wrap break-words">{{ item.reason_code }} · {{ item.reason }}</p>
            <button
              v-if="item.source_event_id"
              class="mt-2 text-primary-600 underline dark:text-primary-400"
              @click="emit('view', item.source_event_id)"
            >
              {{ t('admin.guard.sourceEvent') }}
            </button>
          </div>
          <button
            class="btn btn-secondary btn-sm"
            :disabled="item.status !== 'active'"
            @click="action('quarantine', item.quarantine_id)"
          >
            {{ t('admin.guard.actions.quarantine') }}
          </button>
        </li>
      </ul>
      <p
        v-if="!runtime.quarantines.some((item) => !platform || item.platform === platform)"
        class="text-gray-500 dark:text-gray-400"
      >
        {{ t('admin.guard.empty') }}
      </p>
    </section>
    <section class="card p-5" data-test="fingerprint-panel" :aria-busy="fingerprintLoading">
      <h3 class="font-semibold">{{ t('admin.guard.fingerprints.title') }}</h3>
      <p class="mt-2 text-xs text-gray-500 dark:text-gray-400">{{ t('admin.guard.fingerprints.hint') }}</p>
      <p v-if="fingerprintLoading" role="status" class="mt-3">{{ t('admin.guard.loading') }}</p>
      <div v-else-if="fingerprintError" role="alert" class="mt-3 text-red-600 dark:text-red-300">
        {{ t('admin.guard.loadFailed') }}
        <button class="btn btn-secondary btn-sm ml-2" @click="loadFingerprints()">{{ t('admin.guard.retry') }}</button>
      </div>
      <ul v-else class="divide-y divide-gray-100 dark:divide-dark-700">
        <li v-for="fp in fingerprints" :key="fp.fingerprint_id" class="space-y-2 py-4">
          <p class="text-xs">{{ fp.platform }} · {{ category(fp.category) }} · {{ t(`admin.guard.fingerprints.${fp.status}`) }}</p>
          <p class="whitespace-pre-wrap break-words">{{ fp.sample_excerpt }}</p>
          <p class="text-xs text-gray-500 dark:text-gray-400">{{ t('admin.guard.fingerprints.counts', {tenants:fp.tenant_count, hits:fp.hit_count}) }} · {{ t('admin.guard.expires') }}: {{ formatTime(fp.expires_at, locale) }}</p>
          <div class="flex flex-wrap gap-2">
            <button v-if="fp.source_event_id" class="text-primary-600 underline dark:text-primary-400" @click="emit('view', fp.source_event_id)">{{ t('admin.guard.sourceEvent') }}</button>
            <button class="btn btn-secondary btn-sm" :disabled="fp.status === 'blocked'" @click="fingerprintAction(fp, 'fingerprint_block')">{{ t('admin.guard.actions.fingerprint_block') }}</button>
            <button class="btn btn-secondary btn-sm" :disabled="fp.status === 'dismissed'" @click="fingerprintAction(fp, 'fingerprint_dismiss')">{{ t('admin.guard.actions.fingerprint_dismiss') }}</button>
          </div>
        </li>
      </ul>
      <p v-if="!fingerprintLoading && !fingerprintError && !fingerprints.length" class="mt-3 text-gray-500 dark:text-gray-400">{{ t('admin.guard.empty') }}</p>
    </section>
  </div>
</template>
