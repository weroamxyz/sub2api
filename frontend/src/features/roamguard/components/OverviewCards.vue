<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import type { KPIs } from '../types'
import { formatMetric, KPI_KEYS } from '../viewModel'
defineProps<{ kpis: KPIs }>()
const { t, locale } = useI18n()
</script>
<template>
  <div class="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5" data-test="overview-cards">
    <article v-for="key in KPI_KEYS" :key="key" class="card border-l-4 border-l-primary-500 p-4">
      <h3 class="text-xs font-medium text-gray-500 dark:text-gray-400">
        {{ t(`admin.roamGuard.kpis.${key}`) }}
      </h3>
      <p class="mt-2 text-2xl font-semibold tabular-nums text-gray-950 dark:text-white">
        {{ formatMetric(key, kpis[key], locale) }}
      </p>
    </article>
  </div>
</template>
