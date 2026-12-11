<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import type { RequestPage } from '../types'
import { categoryClass, formatTime } from '../viewModel'
import TenantBadge from './TenantBadge.vue'
defineProps<{ result: RequestPage; loading?: boolean }>()
const emit = defineEmits<{ view: [id: string]; page: [page: number]; pageSize: [size: number] }>()
const { t, te, locale } = useI18n()
const label = (group: string, value: string) =>
  te(`admin.roamGuard.${group}.${value}`) ? t(`admin.roamGuard.${group}.${value}`) : value
</script>
<template>
  <section class="card overflow-hidden" :aria-busy="loading">
    <div class="overflow-x-auto">
      <table class="w-full min-w-[1100px] text-left text-sm">
        <thead class="bg-gray-50 text-xs text-gray-600 dark:bg-dark-800 dark:text-gray-300">
          <tr>
            <th
              v-for="field in ['occurred_at', 'tenant_key', 'platform', 'category', 'decision', 'request_id']"
              :key="field"
              scope="col"
              class="p-4"
            >
              {{ t(`admin.roamGuard.fields.${field}`) }}
            </th>
            <th scope="col" class="p-4">{{ t('admin.roamGuard.details') }}</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-gray-100 dark:divide-dark-700">
          <tr
            v-for="item in result.items"
            :key="item.event_id"
            class="align-top text-gray-800 dark:text-gray-200"
          >
            <td class="whitespace-nowrap p-4 text-xs">{{ formatTime(item.occurred_at, locale) }}</td>
            <td class="p-4">
              <div class="flex items-center gap-2">
                <span class="max-w-48 break-all font-medium">{{ item.tenant_label || item.tenant_key }}</span
                ><TenantBadge :trust="item.tenant_trust" />
              </div>
              <p class="mt-1 max-w-52 break-all text-xs text-gray-500 dark:text-gray-400">
                {{ item.api_key_name || item.api_key_id }} · {{ item.tenant_source }}
              </p>
            </td>
            <td class="p-4">
              <p>{{ label('platforms', item.platform) }}</p>
              <p class="text-xs text-gray-500 dark:text-gray-400">{{ item.model }}</p>
              <p class="text-xs">
                {{ item.account_name || item.account_id }} · {{ label('stages', item.stage) }}
              </p>
            </td>
            <td class="p-4">
              <span
                class="inline-block rounded px-2 py-1 text-xs font-medium"
                :class="categoryClass(item.category)"
                >{{ label('categories', item.category) }}</span
              >
              <p class="mt-1 max-w-xs break-words text-xs">{{ item.summary }}</p>
              <p class="mt-1 text-xs text-gray-500">{{ item.severity }} · {{ item.provider_reason }}</p>
            </td>
            <td class="p-4">
              <p>{{ label('decisions', item.decision) }}</p>
              <p class="text-xs text-gray-500 dark:text-gray-400">
                {{ item.action_status }} · {{ item.http_status_upstream }} → {{ item.http_status_client }}
              </p>
            </td>
            <td class="max-w-52 break-all p-4 font-mono text-xs">
              {{ item.logical_request_id }}
              <p class="mt-1 text-gray-500">{{ item.provider_request_id }}</p>
            </td>
            <td class="p-4">
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                :aria-label="`${t('admin.roamGuard.details')} ${item.event_id}`"
                @click="emit('view', item.event_id)"
              >
                {{ t('admin.roamGuard.details') }}
              </button>
            </td>
          </tr>
          <tr v-if="!result.items.length">
            <td colspan="7" class="p-10 text-center text-gray-500 dark:text-gray-400">
              {{ loading ? t('admin.roamGuard.loading') : t('admin.roamGuard.empty') }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <footer
      class="flex flex-wrap items-center justify-between gap-3 border-t border-gray-200 p-4 text-sm dark:border-dark-700 dark:text-gray-200"
    >
      <span>{{
        t('admin.roamGuard.pagination', {
          total: result.total,
          page: result.page,
          pages: Math.max(1, result.pages),
        })
      }}</span>
      <div class="flex items-center gap-2">
        <select
          class="input"
          :value="result.page_size"
          :disabled="loading"
          :aria-label="t('admin.roamGuard.pageSize')"
          @change="emit('pageSize', Number(($event.target as HTMLSelectElement).value))"
        >
          <option v-for="size in [20, 50, 100]" :key="size" :value="size">{{ size }}</option>
        </select>
        <button
          class="btn btn-secondary btn-sm"
          :disabled="loading || result.page <= 1"
          @click="emit('page', result.page - 1)"
        >
          {{ t('admin.roamGuard.previous') }}
        </button>
        <button
          class="btn btn-secondary btn-sm"
          :disabled="loading || result.page >= result.pages"
          @click="emit('page', result.page + 1)"
        >
          {{ t('admin.roamGuard.next') }}
        </button>
      </div>
    </footer>
  </section>
</template>
