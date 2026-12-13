<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { policyAPI } from '../policyApi'
import { applyPreset, cloneDraft, importPolicyPack, GUARD_PLATFORMS, validActiveLeases, canSaveShutdown, parseTrustedKeyIDs } from '../policyModel'
import type {
  GuardPlatform,
  PolicyDocument,
  PolicyDraft,
  PolicyRule,
  PolicyValidationResult,
  SampleExportBundle
} from '../policyTypes'
import { lockBodyScroll } from '../overlay'
import { CATEGORIES } from '../viewModel'
const props = defineProps<{ sample?: string; samplePlatform?: GuardPlatform; refreshToken?: number }>()
const emit = defineEmits<{ policy: [document: PolicyDocument] }>()
const { t } = useI18n()
const tr = (key: string, args: Record<string, string | number> = {}) =>
  t(`admin.guard.policy.${key}`, args)
const document = ref<PolicyDocument>()
const selected = ref<GuardPlatform>(props.samplePlatform || 'anthropic')
const fullDraft = ref<PolicyDraft>()
const draft = computed({get: () => fullDraft.value?.platforms[selected.value], set: value => {if (value && fullDraft.value) fullDraft.value.platforms[selected.value] = value}})
const platformSamples = ref<Record<GuardPlatform, string>>({anthropic:'', openai:'', antigravity:''})
const trustedKeyIDsText = ref('')
const trustedKeyIDsValid = computed(() => {
  try { parseTrustedKeyIDs(trustedKeyIDsText.value); return true } catch { return false }
})
watch(() => fullDraft.value?.trusted_api_key_ids, ids => { trustedKeyIDsText.value = (ids ?? []).join(', ') })
watch(() => fullDraft.value?.trust_all_api_keys, enabled => {
  if (enabled) trustedKeyIDsText.value = (fullDraft.value?.trusted_api_key_ids ?? []).join(', ')
})
function updateTrustedKeys(event: Event) {
  trustedKeyIDsText.value = (event.target as HTMLInputElement).value
  if (trustedKeyIDsValid.value && fullDraft.value) {
    const ids = parseTrustedKeyIDs(trustedKeyIDsText.value)
    if (JSON.stringify(ids) !== JSON.stringify(fullDraft.value.trusted_api_key_ids)) fullDraft.value.trusted_api_key_ids = ids
  }
  validation.value = undefined
}
const exportAll = ref(false)
const validation = ref<PolicyValidationResult>()
const samples = computed({get:()=>platformSamples.value[selected.value], set:value=>{platformSamples.value[selected.value]=value}})
platformSamples.value[selected.value] = props.sample || ''

watch(selected, () => { validation.value = undefined; editor.value = undefined })
const reason = ref(''),
  error = ref(''),
  message = ref(''),
  busy = ref(false),
  conflict = ref(false)
const importOpen = ref(false),
  importText = ref(''),
  forceObserve = ref(true),
  imported = ref(false)
const bundle = ref<SampleExportBundle>()
const editor = ref<PolicyRule>()
const modal = ref<HTMLElement>()
let restoreFocus: HTMLElement | null = null
let unlock: (() => void) | undefined
const pendingDownloads = new Map<string, ReturnType<typeof setTimeout>>()
watch(
  () => importOpen.value || !!editor.value,
  async (open) => {
    if (open) {
      restoreFocus = window.document.activeElement as HTMLElement
      unlock = lockBodyScroll()
      await nextTick()
      modal.value?.querySelector<HTMLElement>('textarea, input, button')?.focus()
    } else {
      unlock?.()
      unlock = undefined
      restoreFocus?.focus()
    }
  }
)
onBeforeUnmount(() => {
  unlock?.()
  for (const [url, timer] of pendingDownloads) {
    clearTimeout(timer)
    URL.revokeObjectURL(url)
  }
  pendingDownloads.clear()
})
function trap(event: KeyboardEvent) {
  if (event.key !== 'Tab') return
  const elements = [
    ...(modal.value?.querySelectorAll<HTMLElement>('input, textarea, select, button') || [])
  ].filter((e) => !e.hasAttribute('disabled'))
  const first = elements[0],
    last = elements[elements.length - 1]
  if (event.shiftKey && window.document.activeElement === first) {
    event.preventDefault()
    last?.focus()
  } else if (!event.shiftKey && window.document.activeElement === last) {
    event.preventDefault()
    first?.focus()
  }
}
const actions = ref(''),
  targets = ref(''),
  editorError = ref('')
const modes = ['off', 'observe', 'block'] as const
const presets = ['lenient', 'balanced', 'strict'] as const
const numericKeys = [
  'distill_refusal_limit',
  'distill_window_seconds',
  'deny_ttl_seconds',
  'simhash_burst_limit',
  'simhash_burst_rpm',
  'simhash_similarity_percent',
  'tenant_cap',
  'max_accounts_per_tenant',
  'idle_ttl_seconds',
  'reclaim_idle_seconds'
] as const
const hasBlock = computed(() => fullDraft.value?.enabled && GUARD_PLATFORMS.some(platform => {
  const p = fullDraft.value!.platforms[platform]
  return p.enabled && (p.rules.some(r => r.mode === 'block') || p.thresholds.simhash_mode === 'block' || p.thresholds.taint_replay_mode === 'block')
}))
const shutdown = computed(() => !!fullDraft.value && !!document.value && canSaveShutdown(fullDraft.value, cloneDraft(document.value)))
const durationsValid = computed(() => !!fullDraft.value && validActiveLeases(fullDraft.value))
const canSave = computed(() => !busy.value && !conflict.value && durationsValid.value && trustedKeyIDsValid.value &&
  (shutdown.value || (!!validation.value?.valid && (!hasBlock.value ||
    (!!validation.value?.can_activate_block && !validation.value.benign_conflicts.length)))) &&
  reason.value.trim().length >= 3 && reason.value.trim().length <= 1000)
function quickReason() { reason.value = tr('shutdownReason') }

watch(
  () => [props.sample, props.samplePlatform] as const,
  ([value, platform]) => {
    if (platform) selected.value = platform
    if (value) samples.value = value
  }
)
watch(
  fullDraft,
  () => {
    validation.value = undefined
    message.value = ''
  },
  { deep: true, flush: 'sync' }
)
watch(samples, () => {
  validation.value = undefined
})
async function load() {
  busy.value = true
  error.value = ''
  try {
    const data = await policyAPI.getPolicy()
    document.value = { ...data, ...cloneDraft(data) }
    fullDraft.value = cloneDraft(data)
    emit('policy', document.value)
    conflict.value = false
    imported.value = false
    reason.value = ''
  } catch {
    error.value = tr('loadFailed')
  } finally {
    busy.value = false
  }
}
watch(
  () => props.refreshToken,
  () => {
    if (!draft.value) void load()
  }
)
void load()
function preset(value: (typeof presets)[number]) {
  if (draft.value) draft.value = applyPreset(draft.value, value, selected.value)
}
function custom() {
  if (draft.value) draft.value.preset = 'custom'
}
async function validate() {
  if (!draft.value || busy.value || !durationsValid.value || !trustedKeyIDsValid.value) return
  busy.value = true
  error.value = ''
  try {
    validation.value = await policyAPI.validate({
      platform: selected.value,
      ...cloneDraft(fullDraft.value!),
      test_samples: samples.value
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
    })
  } catch {
    error.value = tr('validateFailed')
  } finally {
    busy.value = false
  }
}
async function save() {
  if (!canSave.value || !draft.value || !document.value) return
  busy.value = true
  error.value = ''
  try {
    const data = await policyAPI.save({
      ...cloneDraft(fullDraft.value!),
      expected_version: document.value.version,
      reason: reason.value.trim(),
      force_observe_on_import: imported.value && forceObserve.value
    })
    document.value = { ...data, ...cloneDraft(data) }
    fullDraft.value = cloneDraft(data)
    emit('policy', document.value)
    reason.value = ''
    imported.value = false
    message.value = tr('saved')
  } catch (err) {
    const e = err as {
      status?: number
      message?: string
      response?: { status?: number; data?: { message?: string } }
    }
    conflict.value = (e.status || e.response?.status) === 409
    error.value = conflict.value
      ? tr('conflict')
      : e.response?.data?.message || e.message || tr('saveFailed')
  } finally {
    busy.value = false
  }
}
function openImport() {
  importOpen.value = true
  forceObserve.value = true
  importText.value = ''
}
function importPack() {
  if (!draft.value) return
  try {
    fullDraft.value = importPolicyPack(importText.value, fullDraft.value!, forceObserve.value, selected.value)
    imported.value = true
    importOpen.value = false
    error.value = ''
    message.value = tr('imported')
  } catch {
    error.value = tr('invalidImport')
  }
}
async function readFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  if (file.size > 2 * 1024 * 1024) {
    error.value = tr('invalidImport')
    return
  }
  try {
    importText.value = await file.text()
  } catch {
    error.value = tr('invalidImport')
  }
}
async function exportSamples() {
  busy.value = true
  error.value = ''
  try {
    bundle.value = await policyAPI.exportSamples(14, 100, exportAll.value ? '' : selected.value)
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(bundle.value, null, 2)], {
        type: 'application/json'
      })
    )
    const a = window.document.createElement('a')
    a.href = url
    a.download = 'guard-tuning-bundle.json'
    a.click()
    pendingDownloads.set(url, setTimeout(() => {
      pendingDownloads.delete(url)
      URL.revokeObjectURL(url)
    }, 1000))
  } catch {
    error.value = tr('exportFailed')
  } finally {
    busy.value = false
  }
}
async function copyBundle() {
  if (!bundle.value) return
  try {
    await navigator.clipboard.writeText(
      `${bundle.value.ai_tuning_prompt}\n\n${JSON.stringify(bundle.value, null, 2)}`
    )
    message.value = tr('copied')
  } catch {
    error.value = tr('copyFailed')
  }
}
function edit(rule?: PolicyRule) {
  editor.value = rule
    ? JSON.parse(JSON.stringify(rule))
    : {
        rule_id: `custom_${crypto.randomUUID()}`,
        name: '',
        category: 'reasoning_extraction',
        mode: 'observe',
        builtin: false,
        match_type: 'keyword_pair',
        pattern: '',
        action_keywords: [],
        target_keywords: [],
        max_distance: 80,
        description: ''
      }
  actions.value = editor.value!.action_keywords.join(', ')
  targets.value = editor.value!.target_keywords.join(', ')
  editorError.value = ''
}
function saveRule() {
  if (!editor.value || !draft.value || editor.value.builtin) return
  const rule = {
    ...editor.value,
    action_keywords: actions.value
      .split(/[,，\n]/)
      .map((v) => v.trim())
      .filter(Boolean),
    target_keywords: targets.value
      .split(/[,，\n]/)
      .map((v) => v.trim())
      .filter(Boolean)
  }
  if (
    !rule.name.trim() ||
    !Number.isFinite(rule.max_distance) ||
    rule.max_distance < 1 ||
    (rule.match_type === 'keyword_pair'
      ? !rule.action_keywords.length || !rule.target_keywords.length
      : !rule.pattern.trim())
  ) {
    editorError.value = tr('ruleInvalid')
    return
  }
  const index = draft.value.rules.findIndex((r) => r.rule_id === rule.rule_id)
  if (index < 0) draft.value.rules.push(rule)
  else draft.value.rules[index] = rule
  custom()
  editor.value = undefined
}
function remove(rule: PolicyRule) {
  if (!rule.builtin && draft.value) {
    draft.value.rules = draft.value.rules.filter((r) => r.rule_id !== rule.rule_id)
    custom()
  }
}
</script>
<template>
  <div class="space-y-5 text-gray-900 dark:text-gray-100" :aria-busy="busy">
    <p
      v-if="error"
      role="alert"
      class="rounded-xl bg-red-50 p-4 text-red-700 dark:bg-red-950/30 dark:text-red-300"
    >
      {{ error }}
    </p>
    <p
      v-if="message"
      role="status"
      class="rounded-xl bg-emerald-50 p-4 text-emerald-800 dark:bg-emerald-950/30 dark:text-emerald-200"
    >
      {{ message }}
    </p>
    <p v-if="busy" role="status">{{ t('admin.guard.loading') }}</p>
    <button v-if="!draft || conflict" class="btn btn-secondary" :disabled="busy" @click="load">
      {{ tr('reload') }}
    </button>
    <template v-if="draft && document && fullDraft">
      <section class="card border-2 border-amber-300 p-5 dark:border-amber-700" data-test="global-switch-card">
        <label class="flex flex-wrap items-center gap-3 text-lg font-semibold">
          <input v-model="fullDraft.enabled" type="checkbox" role="switch" :disabled="busy || conflict" :aria-label="tr('globalSwitch')" data-test="global-switch" class="h-5 w-5" />
          {{ tr('globalSwitch') }}
          <span class="rounded-full px-3 py-1 text-xs" :class="fullDraft.enabled ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200' : 'bg-gray-100 text-gray-700 dark:bg-dark-700 dark:text-gray-200'">{{ tr(fullDraft.enabled ? 'enabled' : 'bypass') }}</span>
        </label>
        <p class="mt-3 text-sm">{{ tr('globalSwitchHint') }}</p>
      </section>
      <section class="card p-5 space-y-3" data-test="tenant-trust-card">
        <h3 class="text-lg font-semibold">{{ tr('tenantTrustTitle') }}</h3>
        <label class="flex items-center gap-3 font-semibold"><input v-model="fullDraft.trust_all_api_keys" type="checkbox" role="switch" :disabled="busy || conflict" :aria-label="tr('trustAllKeys')" data-test="trust-all-keys" class="h-5 w-5" />{{ tr('trustAllKeys') }}</label>
        <p class="text-sm text-gray-600 dark:text-gray-300">{{ tr('trustAllKeysHint') }}</p>
        <div v-if="!fullDraft.trust_all_api_keys" class="space-y-2">
          <label class="block text-sm font-medium" for="guard-trusted-key-ids">{{ tr('trustedKeyIDs') }}</label>
          <input id="guard-trusted-key-ids" :value="trustedKeyIDsText" :disabled="busy || conflict" :aria-invalid="!trustedKeyIDsValid" :aria-describedby="trustedKeyIDsValid ? 'guard-key-ids-hint' : 'guard-key-ids-error'" data-test="trusted-key-ids" class="input w-full" placeholder="1, 5" @input="updateTrustedKeys" />
          <p id="guard-key-ids-hint" class="text-sm text-gray-600 dark:text-gray-300">{{ tr('trustedKeyIDsHint') }}</p>
        </div>
        <p v-if="!trustedKeyIDsValid" id="guard-key-ids-error" role="alert" class="text-sm text-red-600 dark:text-red-300">{{ tr('trustedKeyIDsInvalid') }}</p>
      </section>
      <section class="card p-5 space-y-3">
        <div class="flex flex-wrap gap-2" role="group" :aria-label="tr('platformConfiguration')"><button v-for="platform in GUARD_PLATFORMS" :key="platform" class="btn" :class="selected === platform ? 'btn-primary' : 'btn-secondary'" :aria-pressed="selected === platform" :disabled="busy || !!editor || importOpen" :data-test="`platform-${platform}`" @click="selected = platform">{{ tr(platform) }}<span class="ml-2 inline-flex items-center gap-1 text-xs"><span class="h-2 w-2 rounded-full" :class="fullDraft.platforms[platform].enabled ? 'bg-emerald-400' : 'bg-gray-400'" />{{ tr(fullDraft.platforms[platform].enabled ? 'enabled' : 'bypass') }}</span></button></div>
        <p class="text-sm">{{ tr('independent') }}</p>
        <p v-if="selected !== 'anthropic'" class="rounded-lg bg-blue-50 p-3 text-sm dark:bg-blue-950/30">{{ tr('agentHint') }}</p>
      </section>
      <section class="card p-5">
        <label class="flex items-center gap-3 font-semibold"><input v-model="draft.enabled" role="switch" type="checkbox" :disabled="busy || conflict" :aria-label="tr('platformSwitch')" data-test="platform-switch" class="h-5 w-5" />{{ tr('platformSwitch') }}</label>
        <p class="mt-3 text-sm">{{ tr('platformSwitchHint') }}</p>
        <p v-if="!draft.enabled || !fullDraft.enabled" role="status" class="mt-3 rounded-lg bg-amber-50 p-3 text-amber-800 dark:bg-amber-950/30 dark:text-amber-200">{{ tr('disabledDraft') }}</p>
      </section>
      <fieldset :disabled="busy || conflict" class="space-y-5">
        <section class="card p-5" :class="{ 'opacity-60': !draft.enabled || !fullDraft.enabled }">
          <h2 class="text-lg font-semibold">{{ tr('presets') }}</h2>
          <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">
            {{ tr('scope') }} · {{ tr('version', { version: document.version }) }} ·
            {{ document.updated_by }} · {{ document.updated_at }}
          </p>
          <div class="mt-4 grid gap-3 md:grid-cols-3">
            <button
              v-for="item in presets"
              :key="item"
              class="rounded-xl border p-4 text-left"
              :class="
                draft.preset === item
                  ? 'border-primary-500 bg-primary-50 dark:bg-primary-950/30'
                  : 'border-gray-200 dark:border-dark-700'
              "
              :aria-pressed="draft.preset === item"
              :data-test="`preset-${item}`"
              @click="preset(item)"
            >
              <strong class="block">{{ tr(item) }}</strong
              ><span class="mt-2 block text-sm">{{ tr(`${selected === 'anthropic' ? '' : 'agent_'}${item}Hint`) }}</span>
            </button>
          </div>
          <p class="mt-3 text-sm">{{ tr('currentPreset') }}: {{ tr(draft.preset) }}</p>
          <details class="mt-4">
            <summary class="cursor-pointer text-sm font-medium">
              {{ tr('advanced') }}
            </summary>
            <div class="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
              <label v-for="key in numericKeys" :key="key" class="text-sm"
                >{{ tr(key)
                }}<input
                  v-model.number="draft.thresholds[key]"
                  type="number"
                  :min="key === 'idle_ttl_seconds' ? 60 : key === 'reclaim_idle_seconds' ? 30 : 1"
                  :max="(key === 'simhash_similarity_percent' || key === 'max_accounts_per_tenant') ? 100 : key === 'reclaim_idle_seconds' ? draft.thresholds.idle_ttl_seconds : key === 'idle_ttl_seconds' ? 86400 : undefined"
                  class="input mt-1 w-full"
                  :aria-label="tr(key)"
                  @input="custom"
              /></label>
              <label class="text-sm"
                >{{ tr('simhash_mode')
                }}<select
                  v-model="draft.thresholds.simhash_mode"
                  class="input mt-1 w-full"
                  @change="custom"
                >
                  <option v-for="mode in modes" :key="mode" :value="mode">
                    {{ tr(mode) }}
                  </option>
                </select></label
              >
              <label class="text-sm"
                >{{ tr('taint_replay_mode')
                }}<select
                  v-model="draft.thresholds.taint_replay_mode"
                  class="input mt-1 w-full"
                  @change="custom"
                >
                  <option v-for="mode in modes" :key="mode" :value="mode">
                    {{ tr(mode) }}
                  </option>
                </select></label
              >
            </div>
            <p class="mt-3 text-sm text-blue-700 dark:text-blue-300">{{ tr('longRequestHint') }}</p>
          </details>
          <p v-if="!durationsValid" role="alert" class="mt-3 text-sm text-red-600 dark:text-red-300">{{ tr('durationInvalid') }}</p>
        </section>
        <section class="card space-y-3 p-5">
          <h2 class="text-lg font-semibold">{{ tr('aiLoop') }}</h2>
          <label class="flex items-center gap-2 text-sm"><input v-model="exportAll" type="checkbox" data-test="export-all" />{{ tr('exportAll') }}</label>
          <p class="text-sm text-gray-500 dark:text-gray-400">
            {{ tr('aiHint') }}
          </p>
          <div class="flex flex-wrap gap-2">
            <button class="btn btn-secondary" @click="exportSamples">
              {{ tr('export') }}</button
            ><button v-if="bundle" class="btn btn-secondary" @click="copyBundle">
              {{ tr('copy') }}</button
            ><button
              class="btn btn-secondary"
              @click="openImport"
            >
              {{ tr('import') }}
            </button>
          </div>
          <p v-if="bundle" class="text-sm">
            {{ tr('exportCount', { count: bundle.summary.exported_samples }) }}
          </p>
        </section>
        <section class="card p-5" :class="{ 'opacity-60': !draft.enabled || !fullDraft.enabled }">
          <div class="flex items-center justify-between gap-3">
            <h2 class="text-lg font-semibold">{{ tr('rules') }}</h2>
            <button class="btn btn-secondary" data-test="add-rule" @click="edit()">
              {{ tr('addRule') }}
            </button>
          </div>
          <ul class="mt-4 divide-y divide-gray-200 dark:divide-dark-700">
            <li
              v-for="rule in draft.rules"
              :key="rule.rule_id"
              class="flex flex-wrap items-center gap-3 py-4"
            >
              <div class="min-w-0 flex-1">
                <strong class="break-words">{{ rule.name }}</strong
                ><span class="ml-2 rounded bg-gray-100 px-2 py-1 text-xs dark:bg-dark-700">{{
                  tr(rule.builtin ? 'builtin' : 'custom')
                }}</span>
                <p class="mt-1 break-all text-xs text-gray-500 dark:text-gray-400">
                  {{ rule.rule_id }} · {{ t(`admin.guard.categories.${rule.category}`) }} ·
                  {{ rule.description }}
                </p>
              </div>
              <select
                v-model="rule.mode"
                class="input"
                :aria-label="`${rule.name} ${tr('mode')}`"
                @change="custom"
              >
                <option v-for="mode in modes" :key="mode" :value="mode">
                  {{ tr(mode) }}
                </option>
              </select>
              <template v-if="!rule.builtin"
                ><button class="btn btn-secondary btn-sm" @click="edit(rule)">
                  {{ tr('edit') }}</button
                ><button class="btn btn-secondary btn-sm" @click="remove(rule)">
                  {{ tr('delete') }}
                </button></template
              >
            </li>
          </ul>
        </section>
        <section class="card space-y-4 p-5">
          <h2 class="text-lg font-semibold">{{ tr('sandbox') }}</h2>
          <p class="text-sm text-gray-500 dark:text-gray-400">
            {{ tr('sandboxHint', { count: document.benign_corpus_count }) }}
          </p>
          <label class="block text-sm"
            >{{ tr('samples')
            }}<textarea
              v-model="samples"
              rows="5"
              class="input mt-2 w-full"
              :aria-label="tr('samples')"
            />
          </label>
          <button class="btn btn-secondary" data-test="validate" @click="validate">
            {{ tr('validate') }}
          </button>
          <div v-if="validation" class="space-y-3" data-test="validation">
            <p
              class="font-semibold"
              :class="
                validation.benign_conflicts.length
                  ? 'text-red-600 dark:text-red-300'
                  : 'text-emerald-700 dark:text-emerald-300'
              "
            >
              {{
                validation.benign_conflicts.length
                  ? tr('benignFailed')
                  : tr('benignPassed', { count: document.benign_corpus_count })
              }}
            </p>
            <p v-for="item in validation.errors" :key="item" class="text-red-600 dark:text-red-300">
              {{ item }}
            </p>
            <p
              v-for="(item, i) in validation.benign_conflicts"
              :key="i"
              class="rounded bg-red-50 p-3 text-red-700 dark:bg-red-950/30 dark:text-red-300"
            >
              {{ item.platform }} · {{ item.rule_name }} ({{ item.mode }}) — {{ item.sample }}
            </p>
            <p>
              {{
                tr('backtest', {
                  scanned: validation.recent_backtest.scanned_events,
                  matched: validation.recent_backtest.matched_events
                })
              }}
            </p>
            <ul>
              <li
                v-for="item in validation.recent_backtest.by_rule"
                :key="item.rule_id"
                class="text-sm"
              >
                {{ item.rule_id }}: {{ item.matched_count }}
              </li>
            </ul>
            <ul class="space-y-2">
              <li
                v-for="(item, i) in validation.sample_results"
                :key="i"
                class="rounded border border-gray-200 p-3 text-sm dark:border-dark-700"
              >
                <p class="whitespace-pre-wrap break-words">{{ item.sample }}</p>
                <p>
                  {{ item.matched ? tr('matched') : tr('notMatched') }} ·
                  {{ item.matched_rules.map((r) => `${r.rule_name} (${tr(r.mode)})`).join(', ') }}
                </p>
              </li>
            </ul>
          </div>
          <p class="text-sm text-amber-700 dark:text-amber-300">
            {{ tr(shutdown ? 'shutdownSaveHint' : 'saveHint') }}
          </p>
          <label class="block text-sm"
            >{{ tr('reason')
            }}<textarea
              v-model="reason"
              class="input mt-2 w-full"
              rows="2"
              minlength="3"
              maxlength="1000"
              :aria-label="tr('reason')"
            />
          </label>
          <button v-if="shutdown" class="btn btn-secondary" data-test="quick-reason" @click="quickReason">{{ tr('quickReason') }}</button>
          <button class="btn btn-primary" :disabled="!canSave" data-test="save" @click="save">
            {{ tr('save') }}
          </button>
        </section>
      </fieldset>
    </template>
    <div
      v-if="importOpen"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      @click.self="importOpen = false"
      @keydown.esc="importOpen = false"
    >
      <section
        ref="modal"
        @keydown="trap"
        role="dialog"
        aria-modal="true"
        :aria-label="tr('import')"
        class="card max-h-[90vh] w-full max-w-2xl space-y-4 overflow-auto p-6"
      >
        <h2 class="text-lg font-semibold">{{ tr('import') }}</h2>
        <p class="text-sm">{{ tr('importHint') }}</p>
        <input
          type="file"
          accept=".json,application/json"
          :aria-label="tr('file')"
          @change="readFile"
        />
        <textarea
          v-model="importText"
          class="input w-full font-mono text-xs"
          rows="10"
          :aria-label="tr('json')"
        />
        <label class="flex items-start gap-2 text-sm"
          ><input v-model="forceObserve" type="checkbox" class="mt-1" />{{
            tr('forceObserve')
          }}</label
        >
        <p v-if="error" role="alert" class="text-red-600 dark:text-red-300">
          {{ error }}
        </p>
        <div class="flex gap-2">
          <button class="btn btn-primary" @click="importPack">
            {{ tr('applyImport') }}</button
          ><button class="btn btn-secondary" @click="importOpen = false">
            {{ t('admin.guard.cancel') }}
          </button>
        </div>
      </section>
    </div>
    <div
      v-if="editor"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      @click.self="editor = undefined"
      @keydown.esc="editor = undefined"
    >
      <form
        ref="modal"
        @keydown="trap"
        role="dialog"
        aria-modal="true"
        :aria-label="tr('ruleEditor')"
        class="card max-h-[90vh] w-full max-w-xl space-y-4 overflow-auto p-6"
        @submit.prevent="saveRule"
      >
        <h2 class="text-lg font-semibold">{{ tr('ruleEditor') }}</h2>
        <label class="block text-sm"
          >{{ tr('name')
          }}<input
            v-model="editor.name"
            class="input mt-1 w-full"
            required
            :aria-label="tr('name')"
        /></label>
        <label class="block text-sm"
          >{{ tr('category')
          }}<select v-model="editor.category" class="input mt-1 w-full">
            <option v-for="category in CATEGORIES" :key="category" :value="category">
              {{ t(`admin.guard.categories.${category}`) }}
            </option>
          </select></label
        >
        <label class="block text-sm"
          >{{ tr('matchType')
          }}<select
            v-model="editor.match_type"
            class="input mt-1 w-full"
            :aria-label="tr('matchType')"
          >
            <option value="keyword_pair">{{ tr('keywordPair') }}</option>
            <option value="regex">{{ tr('regex') }}</option>
          </select></label
        >
        <template v-if="editor.match_type === 'keyword_pair'"
          ><label class="block text-sm"
            >{{ tr('actions')
            }}<input
              v-model="actions"
              class="input mt-1 w-full"
              :aria-label="tr('actions')" /></label
          ><label class="block text-sm"
            >{{ tr('targets')
            }}<input
              v-model="targets"
              class="input mt-1 w-full"
              :aria-label="tr('targets')" /></label
          ><label class="block text-sm"
            >{{ tr('distance')
            }}<input
              v-model.number="editor.max_distance"
              type="number"
              min="1"
              class="input mt-1 w-full"
              :aria-label="tr('distance')" /></label
        ></template>
        <label v-else class="block text-sm"
          >{{ tr('pattern')
          }}<textarea
            v-model="editor.pattern"
            class="input mt-1 w-full font-mono"
            :aria-label="tr('pattern')"
          />
        </label>
        <label class="block text-sm"
          >{{ tr('description') }}<input v-model="editor.description" class="input mt-1 w-full"
        /></label>
        <p v-if="editorError" role="alert" class="text-red-600 dark:text-red-300">
          {{ editorError }}
        </p>
        <p class="text-sm text-gray-500 dark:text-gray-400">
          {{ tr('newObserve') }}
        </p>
        <div class="flex gap-2">
          <button class="btn btn-primary" type="submit">
            {{ tr('applyRule') }}</button
          ><button class="btn btn-secondary" type="button" @click="editor = undefined">
            {{ t('admin.guard.cancel') }}
          </button>
        </div>
      </form>
    </div>
  </div>
</template>
