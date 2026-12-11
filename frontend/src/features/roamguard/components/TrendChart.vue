<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  Tooltip,
  Legend,
  type ChartOptions,
} from 'chart.js'
import { Bar } from 'vue-chartjs'
import type { TrendBucket } from '../types'
import { formatTime, trendDatasets } from '../viewModel'
ChartJS.register(CategoryScale, LinearScale, BarElement, Tooltip, Legend)
const props = defineProps<{ buckets: TrendBucket[] }>()
const { t, locale } = useI18n()
const dark = ref(false)
let observer: MutationObserver | undefined
onMounted(() => {
  const sync = () => {
    dark.value = document.documentElement.classList.contains('dark')
  }
  sync()
  observer = new MutationObserver(sync)
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
})
onBeforeUnmount(() => observer?.disconnect())
const data = computed(() => ({
  labels: props.buckets.map((bucket) => formatTime(bucket.bucket_start, locale.value)),
  datasets: trendDatasets(props.buckets, (category) => t(`admin.roamGuard.categories.${category}`)),
}))
const options = computed<ChartOptions<'bar'>>(() => {
  const text = dark.value ? '#d1d5db' : '#4b5563'
  const grid = dark.value ? '#374151' : '#e5e7eb'
  return {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    plugins: { legend: { labels: { color: text } } },
    scales: {
      x: { stacked: true, ticks: { color: text, maxTicksLimit: 8 }, grid: { display: false } },
      y: { stacked: true, beginAtZero: true, ticks: { color: text, precision: 0 }, grid: { color: grid } },
    },
  }
})
</script>
<template>
  <section class="card p-5">
    <h2 class="font-semibold text-gray-950 dark:text-white">{{ t('admin.roamGuard.trend') }}</h2>
    <p class="mb-4 mt-1 text-xs text-gray-500 dark:text-gray-400">{{ t('admin.roamGuard.trendHint') }}</p>
    <div v-if="buckets.length" class="h-80">
      <Bar :data="data" :options="options" :aria-label="t('admin.roamGuard.trend')" role="img" />
    </div>
    <p v-else class="py-12 text-center text-sm text-gray-500 dark:text-gray-400">
      {{ t('admin.roamGuard.empty') }}
    </p>
  </section>
</template>
