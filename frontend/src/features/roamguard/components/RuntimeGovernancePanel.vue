<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import type { ActionTarget, Runtime } from '../types'
import { categoryClass, formatTime, resolveAction } from '../viewModel'
import TenantBadge from './TenantBadge.vue'
const props = defineProps<{ runtime: Runtime; platform?: string }>()
const emit = defineEmits<{ action: [target: ActionTarget]; view: [id: string] }>()
const { t, te, locale } = useI18n()
function action(kind: ActionTarget['kind'], id: string) {
  const target = resolveAction(props.runtime, kind, id)
  if (target) emit('action', target)
}
const category = (value: string) =>
  te(`admin.roamGuard.categories.${value}`) ? t(`admin.roamGuard.categories.${value}`) : value
</script>
<template>
  <div class="space-y-5 text-sm text-gray-800 dark:text-gray-200">
    <section class="card p-5">
      <h2 class="text-lg font-semibold">{{ t('admin.roamGuard.runtime.title') }}</h2>
      <p class="mt-2 text-gray-600 dark:text-gray-400">
        {{ runtime.lease_mode }} ·
        {{
          t('admin.roamGuard.runtime.ttls', {
            idle: runtime.idle_ttl_seconds,
            reclaim: runtime.reclaim_idle_seconds,
          })
        }}
      </p>
      <p class="mt-1 text-xs text-gray-500 dark:text-gray-400">
        {{ t('admin.roamGuard.runtime.liveHint') }} · {{ formatTime(runtime.as_of, locale) }}
      </p>
    </section>
    <section class="card overflow-hidden">
      <h3 class="p-5 font-semibold">
        {{ t('admin.roamGuard.runtime.leases') }} ({{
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
                ]"
                :key="field"
                scope="col"
                class="whitespace-nowrap p-4"
              >
                {{ t(`admin.roamGuard.fields.${field}`) }}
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
              <td class="p-4 tabular-nums">{{ lease.inflight }}</td>
              <td class="p-4">
                {{ formatTime(lease.last_activity_at, locale) }}
                <p class="mt-1 text-gray-500">
                  {{ t('admin.roamGuard.fields.acquired_at') }}: {{ formatTime(lease.acquired_at, locale) }}
                </p>
              </td>
              <td class="p-4">{{ formatTime(lease.idle_expires_at, locale) }}</td>
              <td class="p-4">
                {{ lease.reclaimable ? t('admin.roamGuard.yes') : t('admin.roamGuard.no') }}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p
        v-if="!runtime.leases.some((item) => !platform || item.platform === platform)"
        class="p-5 text-gray-500 dark:text-gray-400"
      >
        {{ t('admin.roamGuard.empty') }}
      </p>
    </section>
    <section class="card p-5">
      <h3 class="mb-3 font-semibold">{{ t('admin.roamGuard.runtime.denies') }}</h3>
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
              {{ t('admin.roamGuard.fields.api_key_id') }}: {{ item.api_key_id }} · {{ item.status }} · v{{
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
              {{ t('admin.roamGuard.sourceEvent') }}
            </button>
          </div>
          <button
            class="btn btn-secondary btn-sm"
            :disabled="item.status !== 'active'"
            @click="action('deny', item.deny_id)"
          >
            {{ t('admin.roamGuard.actions.deny') }}
          </button>
        </li>
      </ul>
      <p v-if="!runtime.denies.length" class="text-gray-500 dark:text-gray-400">
        {{ t('admin.roamGuard.empty') }}
      </p>
    </section>
    <section class="card p-5">
      <h3 class="mb-3 font-semibold">{{ t('admin.roamGuard.runtime.taints') }}</h3>
      <ul class="divide-y divide-gray-100 dark:divide-dark-700">
        <li
          v-for="item in runtime.taints"
          :key="item.taint_id"
          class="flex flex-wrap items-start justify-between gap-3 py-4"
        >
          <div>
            <p class="break-all font-medium">{{ item.tenant_label || item.tenant_key }}</p>
            <p class="mt-1 text-xs">
              {{ t('admin.roamGuard.fields.api_key_id') }}: {{ item.api_key_id }} · {{ item.status }} · v{{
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
              {{ t('admin.roamGuard.parentEvent') }}
            </button>
          </div>
          <button
            class="btn btn-secondary btn-sm"
            :disabled="item.status !== 'active'"
            @click="action('taint', item.taint_id)"
          >
            {{ t('admin.roamGuard.actions.taint') }}
          </button>
        </li>
      </ul>
      <p v-if="!runtime.taints.length" class="text-gray-500 dark:text-gray-400">
        {{ t('admin.roamGuard.empty') }}
      </p>
    </section>
    <section class="card p-5">
      <h3 class="mb-3 font-semibold">{{ t('admin.roamGuard.runtime.quarantines') }}</h3>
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
              {{ t('admin.roamGuard.sourceEvent') }}
            </button>
          </div>
          <button
            class="btn btn-secondary btn-sm"
            :disabled="item.status !== 'active'"
            @click="action('quarantine', item.quarantine_id)"
          >
            {{ t('admin.roamGuard.actions.quarantine') }}
          </button>
        </li>
      </ul>
      <p
        v-if="!runtime.quarantines.some((item) => !platform || item.platform === platform)"
        class="text-gray-500 dark:text-gray-400"
      >
        {{ t('admin.roamGuard.empty') }}
      </p>
    </section>
  </div>
</template>
