<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { TriggerFilters } from '../types'
import { CATEGORIES, DECISIONS, emptyFilters, PLATFORMS, positiveID, STAGES } from '../viewModel'
const props = defineProps<{ filters: TriggerFilters; loading?: boolean }>()
const emit = defineEmits<{ apply: [filters: TriggerFilters] }>()
const { t, te } = useI18n()
const draft = reactive({ ...props.filters })
const error = ref('')
watch(
  () => props.filters,
  (value) => {
    Object.assign(draft, value)
    error.value = ''
  },
  { deep: true }
)
const selectFields = [
  { key: 'platform', values: PLATFORMS, labels: 'platforms' },
  { key: 'stage', values: STAGES, labels: 'stages' },
  { key: 'category', values: CATEGORIES, labels: 'categories' },
  { key: 'decision', values: DECISIONS, labels: 'decisions' },
] as const
const textFields = ['api_key_id', 'tenant_key', 'account_id', 'request_id', 'keyword'] as const
function apply() {
  error.value = ''
  try {
    positiveID(draft.api_key_id)
    positiveID(draft.account_id)
    emit('apply', { ...draft })
  } catch {
    error.value = t('admin.roamGuard.invalidID')
  }
}
</script>
<template>
  <form class="card grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-5" @submit.prevent="apply">
    <p v-if="error" role="alert" class="text-sm text-red-600 dark:text-red-300 sm:col-span-2 xl:col-span-5">
      {{ error }}
    </p>
    <label v-for="field in selectFields" :key="field.key" class="text-xs text-gray-600 dark:text-gray-300">
      {{ t(`admin.roamGuard.fields.${field.key}`) }}
      <select
        v-model="draft[field.key]"
        class="input mt-1 w-full"
        :aria-label="t(`admin.roamGuard.fields.${field.key}`)"
      >
        <option value="">{{ t('admin.roamGuard.all') }}</option>
        <option v-for="value in field.values" :key="value" :value="value">
          {{ t(`admin.roamGuard.${field.labels}.${value}`) }}
        </option>
        <option
          v-if="draft[field.key] && !field.values.some((value) => value === draft[field.key])"
          :value="draft[field.key]"
        >
          {{
            te(`admin.roamGuard.${field.labels}.${draft[field.key]}`)
              ? t(`admin.roamGuard.${field.labels}.${draft[field.key]}`)
              : draft[field.key]
          }}
        </option>
      </select>
    </label>
    <label v-for="field in textFields" :key="field" class="text-xs text-gray-600 dark:text-gray-300">
      {{ t(`admin.roamGuard.fields.${field}`) }}
      <input
        v-model="draft[field]"
        class="input mt-1 w-full"
        type="text"
        :inputmode="field === 'api_key_id' || field === 'account_id' ? 'numeric' : undefined"
        :pattern="field === 'api_key_id' || field === 'account_id' ? '[0-9]+' : undefined"
        :aria-label="t(`admin.roamGuard.fields.${field}`)"
      />
    </label>
    <div class="flex items-end gap-2">
      <button type="submit" class="btn btn-primary" :disabled="loading">
        {{ t('admin.roamGuard.apply') }}
      </button>
      <button
        type="button"
        class="btn btn-secondary"
        :disabled="loading"
        @click="emit('apply', emptyFilters())"
      >
        {{ t('admin.roamGuard.reset') }}
      </button>
    </div>
  </form>
</template>
