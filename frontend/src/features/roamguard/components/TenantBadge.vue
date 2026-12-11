<script setup lang="ts">
import { useI18n } from 'vue-i18n'
defineProps<{ trust: string }>()
const { t, te } = useI18n()
</script>
<template>
  <span
    class="inline-flex rounded border px-1.5 py-0.5 text-xs font-semibold"
    :class="
      trust === 'T1'
        ? 'border-emerald-300 text-emerald-700 dark:text-emerald-300'
        : trust === 'T2'
          ? 'border-amber-300 text-amber-700 dark:text-amber-300'
          : 'border-gray-300 text-gray-600 dark:text-gray-300'
    "
    :title="te(`admin.roamGuard.trust.${trust}`) ? t(`admin.roamGuard.trust.${trust}`) : trust"
    >{{ trust || '—' }}</span
  >
</template>
