<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Toggle from '@/components/common/Toggle.vue'
import Select from '@/components/common/Select.vue'
import GovernanceActionDialog from './GovernanceActionDialog.vue'
import { analyzerAPI } from '../analyzerApi'
import type { AnalyzerConfig, AnalyzerConfigPayload, AnalysisJob, RuleCandidate } from '../analyzerTypes'
import type { ActionResult, ActionTarget } from '../types'
import { GUARD_PLATFORMS } from '../policyModel'
const props = withDefaults(defineProps<{ active?: boolean }>(), { active: true })
const emit = defineEmits<{ approved: []; pendingCount: [] }>()
const { t } = useI18n()
const tr = (key: string, args: Record<string, string | number> = {}) => t(`admin.guard.analyzer.${key}`, args)
const config = ref<AnalyzerConfig>()
const savedConfig = ref<AnalyzerConfig>()
const configExpanded = ref(true)
const configured = computed(() => !!savedConfig.value?.has_api_key && !!savedConfig.value.base_url && !!savedConfig.value.model)
const savedReady = computed(() => configured.value && !!savedConfig.value?.enabled)
const apiKey = ref(''), clearKey = ref(false), reason = ref('')
const candidates = ref<RuleCandidate[]>([]), jobs = ref<AnalysisJob[]>([])
const platform = ref(''), status = ref('pending'), offset = ref(0), busy = ref(false), error = ref(''), notice = ref('')
const conflict = ref(false), target = ref<ActionTarget | null>(null)
const controller = new AbortController()
let timer: ReturnType<typeof setInterval> | undefined
let listVersion = 0
const platformOptions = computed(() => [{value: '', label: t('admin.guard.all')}, ...GUARD_PLATFORMS.map(value => ({value, label: value}))])
const statuses = ['pending', 'approved_observe', 'approved_block', 'rejected', 'superseded'] as const
const statusOptions = computed(() => [{value: '', label: t('admin.guard.all')}, ...statuses.map(value => ({value, label: tr(`status_${value}`)}))])
const limits = [
  {key: 'schedule_interval_hours', min: 0, max: 168}, {key: 'min_events_threshold', min: 1, max: 1000},
  {key: 'lookback_hours', min: 1, max: 72}, {key: 'daily_run_limit', min: 1, max: 48},
  {key: 'max_input_samples', min: 5, max: 100}, {key: 'max_candidates_per_run', min: 1, max: 10},
  {key: 'timeout_seconds', min: 10, max: 180},
] as const
const valid = computed(() => !!config.value && limits.every(({key, min, max}) => Number.isInteger(config.value![key]) && config.value![key] >= min && config.value![key] <= max))
function payload(): AnalyzerConfigPayload {
  return {...config.value!, api_key: apiKey.value, clear_api_key: clearKey.value, expected_version: config.value!.version, reason: reason.value.trim()}
}
async function refreshLists() {
  const version = ++listVersion
  const [list, history] = await Promise.all([
    analyzerAPI.candidates(platform.value, status.value, 50, offset.value, controller.signal),
    analyzerAPI.jobs(20, 0, controller.signal),
  ])
  if (version === listVersion && !controller.signal.aborted) { candidates.value = list.items; jobs.value = history.items; emit('pendingCount') }
}
async function load() {
  busy.value = true
  error.value = ''
  try {
    const result = await analyzerAPI.get(controller.signal)
    config.value = result.config
    savedConfig.value = {...result.config}
    configExpanded.value = !configured.value
    jobs.value = result.jobs
    apiKey.value = ''; clearKey.value = false; reason.value = ''; conflict.value = false
    await refreshLists()
  } catch { if (!controller.signal.aborted) error.value = tr('failed') }
  finally { busy.value = false }
}
async function action(kind: 'save' | 'test' | 'run') {
  if (!config.value || busy.value || conflict.value || (kind !== 'run' && !valid.value)) return
  busy.value = true; error.value = ''; notice.value = ''
  try {
    if (kind === 'save') {
      if (Array.from(reason.value.trim()).length < 3) return
      config.value = await analyzerAPI.save(payload())
      savedConfig.value = {...config.value}
      configExpanded.value = !configured.value
      apiKey.value = ''; clearKey.value = false; reason.value = ''; notice.value = tr('saved')
    } else if (kind === 'test') {
      const result = await analyzerAPI.test(payload())
      if (result.connected) notice.value = tr('connected', {ms: result.latency_ms})
      else error.value = tr('testFailedReason', {reason: result.error_message || tr('testFailed')})
    } else {
      const result = await analyzerAPI.run(platform.value)
      notice.value = tr(`job_${result.status}`)
      await refreshLists()
    }
  } catch (err) {
    conflict.value = (err as {status?: number})?.status === 409
    const message = (err as {message?: unknown})?.message
    error.value = conflict.value ? tr('conflict') : kind === 'test' && typeof message === 'string' ? tr('testFailedReason', {reason: message}) : tr('failed')
  } finally { busy.value = false }
}
function review(candidate: RuleCandidate, kind: 'candidate_observe' | 'candidate_block' | 'candidate_reject') {
  if (kind === 'candidate_block' && !candidate.can_block) return
  target.value = {kind, id: candidate.candidate_id, version: candidate.version, label: `${candidate.platform} · ${candidate.rule_json.name}`}
}
async function reviewed(result: ActionResult) {
  target.value = null
  if (result.status !== 'rejected') emit('approved')
  await refreshLists().catch(() => { error.value = tr('failed') })
}
watch(clearKey, clear => { if (clear) apiKey.value = '' })
watch([platform, status], () => {
  if (offset.value !== 0) { offset.value = 0; return }
  void refreshLists().catch(() => {error.value = tr('failed')})
})
watch(offset, () => { void refreshLists().catch(() => {error.value = tr('failed')}) })
onMounted(() => {
  void load()
  timer = setInterval(() => { if (props.active && !document.hidden && !busy.value && !target.value) void refreshLists().catch(() => {error.value = tr('failed')}) }, 15000)
})
onBeforeUnmount(() => { clearInterval(timer); controller.abort(); listVersion++ })
</script>
<template>
  <section class="card space-y-5 p-5" data-test="analyzer-panel">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div><h2 class="text-lg font-semibold">{{ tr('title') }}</h2><p class="mt-1 text-sm text-gray-500 dark:text-gray-400">{{ tr('hint') }}</p></div>
      <div class="flex flex-wrap gap-2"><button type="button" class="btn btn-primary" :disabled="busy || !savedReady || conflict" data-test="run-analyzer" @click="action('run')">{{ tr('run') }}</button>
      <button class="btn btn-secondary" :disabled="busy" data-test="reload-analyzer" @click="load">{{ t('admin.guard.refresh') }}</button></div>
    </div>
    <div v-if="savedConfig" class="flex flex-wrap items-center justify-between gap-3 rounded-xl bg-gray-50 p-3 dark:bg-dark-800">
      <div class="min-w-0 text-sm"><span class="font-medium" data-test="analyzer-channel-status">{{ tr(!configured ? 'channelUnconfigured' : savedConfig.enabled ? 'channelEnabled' : 'channelDisabled') }}</span><p v-if="configured" class="mt-1 break-all text-xs text-gray-500 dark:text-gray-400">{{ savedConfig.model }} · {{ savedConfig.base_url }}</p></div>
      <button type="button" class="btn btn-secondary btn-sm" :aria-expanded="configExpanded" aria-controls="guard-analyzer-configuration" data-test="toggle-analyzer-config" @click="configExpanded = !configExpanded">{{ tr(configExpanded ? 'collapseConfig' : 'configureChannel') }}</button>
    </div>
    <p v-if="error" role="alert" class="text-sm text-red-600 dark:text-red-300">{{ error }}</p>
    <p v-if="notice" role="status" class="text-sm text-emerald-700 dark:text-emerald-300">{{ notice }}</p>
    <form v-if="config" v-show="configExpanded" id="guard-analyzer-configuration" class="space-y-4" @submit.prevent="action('save')">
      <label class="flex items-center justify-between gap-3 rounded-xl border border-gray-200 p-4 dark:border-dark-700">
        <span><strong>{{ tr('enabled') }}</strong><span class="mt-1 block text-xs text-gray-500 dark:text-gray-400">{{ tr('killSwitch') }}</span></span>
        <Toggle v-model="config.enabled" :disabled="busy" :aria-label="tr('enabled')" />
      </label>
      <div class="grid gap-4 md:grid-cols-2">
        <label class="text-sm">{{ tr('base_url') }}<input v-model="config.base_url" class="input mt-1 w-full" type="url" maxlength="2048" :disabled="busy" placeholder="https://api.example.com/v1" data-test="analyzer-url" /></label>
        <label class="text-sm">{{ tr('model') }}<input v-model="config.model" class="input mt-1 w-full" maxlength="200" :disabled="busy" data-test="analyzer-model" /></label>
        <label class="text-sm">{{ tr('apiKey') }}<input v-model="apiKey" class="input mt-1 w-full" type="password" autocomplete="new-password" maxlength="4096" :disabled="busy || clearKey" :placeholder="config.has_api_key ? config.api_key_masked : tr('keyPlaceholder')" data-test="analyzer-key" /><span class="mt-1 block text-xs text-gray-500 dark:text-gray-400">{{ tr('keyHint') }}</span></label>
        <label class="flex items-center justify-between gap-3 text-sm"><span>{{ tr('clearKey') }}</span><Toggle v-model="clearKey" :disabled="busy" :aria-label="tr('clearKey')" /></label>
        <label v-for="limit in limits" :key="limit.key" class="text-sm">{{ tr(limit.key) }}<input v-model.number="config[limit.key]" class="input mt-1 w-full" type="number" :min="limit.min" :max="limit.max" required :disabled="busy" /></label>
        <label class="text-sm">{{ t('admin.guard.reason') }}<input v-model="reason" class="input mt-1 w-full" minlength="3" maxlength="1000" :disabled="busy" data-test="analyzer-reason" /></label>
      </div>
      <p class="text-xs text-gray-500 dark:text-gray-400">{{ tr('scheduleHint') }}</p>
      <div class="flex flex-wrap gap-2">
        <button type="button" class="btn btn-secondary" :disabled="busy || !valid || conflict" data-test="test-analyzer" @click="action('test')">{{ tr('test') }}</button>
        <button type="submit" class="btn btn-primary" :disabled="busy || !valid || conflict || Array.from(reason.trim()).length < 3" data-test="save-analyzer">{{ tr('save') }}</button>
      </div>
    </form>
    <div class="border-t border-gray-200 pt-5 dark:border-dark-700">
      <div class="flex flex-wrap items-center gap-3"><h3 class="mr-auto font-semibold">{{ tr('queue') }}</h3><Select v-model="platform" :options="platformOptions" :aria-label="t('admin.guard.globalPlatform')" class="w-40" /><Select v-model="status" :options="statusOptions" :aria-label="tr('status')" class="w-48" /></div>
      <p v-if="!candidates.length" class="mt-4 text-sm text-gray-500 dark:text-gray-400">{{ tr('empty') }}</p>
      <ul class="mt-4 space-y-4">
        <li v-for="candidate in candidates" :key="candidate.candidate_id" class="rounded-xl border border-gray-200 p-4 dark:border-dark-700" data-test="rule-candidate">
          <div class="flex flex-wrap items-center gap-2"><strong>{{ candidate.rule_json.name }}</strong><span class="text-xs">{{ candidate.platform }} · {{ candidate.rule_json.category }} · {{ tr(`status_${candidate.status}`) }}</span><span class="rounded bg-gray-100 px-2 py-1 text-xs dark:bg-dark-700">{{ tr(candidate.can_block ? 'safeBlock' : 'observeOnly') }}</span></div>
          <p class="mt-2 break-words text-sm">{{ candidate.rationale }}</p>
          <pre class="mt-2 overflow-x-auto rounded bg-gray-50 p-3 text-xs dark:bg-dark-800">{{ candidate.rule_json.match_type === 'regex' ? candidate.rule_json.pattern : JSON.stringify({action_keywords: candidate.rule_json.action_keywords, target_keywords: candidate.rule_json.target_keywords, max_distance: candidate.rule_json.max_distance}, null, 2) }}</pre>
          <p class="mt-2 text-xs">{{ tr('validation', {corpus: candidate.validation_report.benign_corpus_count, collisions: candidate.validation_report.benign_collisions.length, recall: candidate.validation_report.source_recall, hits: candidate.validation_report.historical_hits}) }}</p>
          <details class="mt-2 text-sm"><summary class="cursor-pointer">{{ tr('samples') }}</summary><ul class="mt-2 space-y-2"><li v-for="(sample, index) in candidate.sample_excerpts" :key="index" class="break-words rounded bg-gray-50 p-2 dark:bg-dark-800">{{ sample }}</li></ul><ul class="mt-2 text-red-600 dark:text-red-300"><li v-for="(sample, index) in candidate.validation_report.benign_collisions" :key="index">{{ sample }}</li><li v-for="issue in candidate.validation_report.rejection_reasons" :key="issue">{{ issue }}</li></ul></details>
          <div v-if="candidate.status === 'pending'" class="mt-3 flex flex-wrap gap-2">
            <button class="btn btn-primary" data-test="approve-observe" @click="review(candidate, 'candidate_observe')">{{ tr('approveObserve') }}</button>
            <button class="btn btn-secondary" :disabled="!candidate.can_block" :title="candidate.can_block ? tr('approveBlock') : tr('blockUnavailable')" data-test="approve-block" @click="review(candidate, 'candidate_block')">{{ tr('approveBlock') }}</button>
            <button class="btn btn-secondary" data-test="reject-candidate" @click="review(candidate, 'candidate_reject')">{{ tr('reject') }}</button>
          </div>
        </li>
      </ul>
      <div class="mt-3 flex justify-end gap-2"><button class="btn btn-secondary" :disabled="offset === 0" @click="offset = Math.max(0, offset - 50)">{{ t('admin.guard.previous') }}</button><button class="btn btn-secondary" :disabled="candidates.length < 50" @click="offset += 50">{{ t('admin.guard.next') }}</button></div>
    </div>
    <details class="border-t border-gray-200 pt-4 dark:border-dark-700"><summary class="cursor-pointer font-semibold">{{ tr('jobs') }}</summary><ul class="mt-3 divide-y divide-gray-200 dark:divide-dark-700"><li v-for="job in jobs" :key="job.job_id" class="py-3 text-sm"><span>{{ job.started_at }} · {{ tr(`trigger_${job.trigger_mode}`) }} · {{ job.platform || t('admin.guard.all') }} · {{ tr(`job_${job.status}`) }}</span><p class="mt-1 text-xs text-gray-500 dark:text-gray-400">{{ tr('jobCounts', {scanned: job.scanned_events, samples: job.sent_samples, created: job.candidates_created, rejected: job.candidates_rejected}) }}</p><p v-if="job.error_message" class="mt-1 text-red-600 dark:text-red-300">{{ job.error_message }}</p></li></ul></details>
    <GovernanceActionDialog :target="target" @close="target = null" @completed="reviewed" @stale="refreshLists().catch(() => { error = tr('failed') })" />
  </section>
</template>
