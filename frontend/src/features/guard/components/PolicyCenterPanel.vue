<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import Toggle from '@/components/common/Toggle.vue'
import Select from '@/components/common/Select.vue'
import PlatformIcon from '@/components/common/PlatformIcon.vue'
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
const props = defineProps<{ active?: boolean; sample?: string; samplePlatform?: GuardPlatform; refreshToken?: number }>()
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
const approvalNotice = ref('')
async function candidateApproved() {
  if (hasUnsavedChanges.value) { approvalNotice.value = tr('approvalDraftPreserved'); return }
  await load()
  approvalNotice.value = error.value ? '' : tr('approvalLoaded')
}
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
const officialClientGatewayOverride = JSON.stringify(
  {
    'X-Sub2API-Tenant-ID': '{user_id}',
    'X-Sub2API-Client-UA': '{client_header:User-Agent}',
    'X-Sub2API-Client-Originator': '{client_header:Originator}',
    're:(?i)^(x-app|x-title|http-referer|referer|origin|openai-beta|x-codex-.*|x-openai-.*|x-responsesapi-.*|x-stainless-.*|anthropic-dangerous-direct-browser-access|x-opencode-.*|x-zcode-.*|x-goog-api-client|session-id|session_id|thread-id|thread_id)$':
      ''
  },
  null,
  2
)
const presets = ['lenient', 'balanced', 'strict', 'custom'] as const
const presetOptions = computed(() => presets.map(value => ({ value, label: tr(value) })))
const presetHint = computed(() => {
  if (!draft.value || draft.value.preset === 'custom') return tr('customHint')
  return tr(`${selected.value === 'anthropic' ? '' : 'agent_'}${draft.value.preset}Hint`)
})
const hasUnsavedChanges = computed(() => !!fullDraft.value && !!document.value && (
  JSON.stringify(cloneDraft(fullDraft.value)) !== JSON.stringify(cloneDraft(document.value)) || !trustedKeyIDsValid.value
))
const saveSection = ref<HTMLElement>()
function reviewAndSave() {
  saveSection.value?.focus({ preventScroll: true })
  saveSection.value?.scrollIntoView({
    behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
    block: 'start'
  })
}
async function handlePlatformKeydown(event: KeyboardEvent, platform: GuardPlatform) {
  if (event.altKey || event.ctrlKey || event.metaKey || busy.value || editor.value || importOpen.value) return
  const index = GUARD_PLATFORMS.indexOf(platform)
  let next: number
  switch (event.key) {
    case 'ArrowRight': next = (index + 1) % GUARD_PLATFORMS.length; break
    case 'ArrowLeft': next = (index + GUARD_PLATFORMS.length - 1) % GUARD_PLATFORMS.length; break
    case 'Home': next = 0; break
    case 'End': next = GUARD_PLATFORMS.length - 1; break
    default: return
  }
  event.preventDefault()
  selected.value = GUARD_PLATFORMS[next]!
  await nextTick()
  window.document.getElementById(`guard-platform-tab-${selected.value}`)?.focus()
}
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
const draftStatus = computed(() => {
  if (conflict.value) return tr('conflict')
  if (!trustedKeyIDsValid.value) return tr('trustedKeyIDsInvalid')
  if (!durationsValid.value) return tr('durationInvalid')
  if (busy.value) return t('admin.guard.loading')
  if (canSave.value) return tr('readyToSave')
  if (shutdown.value) return tr('shutdownSaveHint')
  if (hasBlock.value && validation.value?.benign_conflicts.length) return tr('benignFailed')
  if (validation.value?.valid && (!hasBlock.value || (validation.value.can_activate_block && !validation.value.benign_conflicts.length))) {
    return tr('validatedDraft')
  }
  return tr('unsavedHint')
})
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
    approvalNotice.value = ''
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
    void candidateApproved()
  }
)
void load()
function preset(value: unknown) {
  if (!draft.value) return
  if (value === 'custom') custom()
  else if (value === 'lenient' || value === 'balanced' || value === 'strict') {
    draft.value = applyPreset(draft.value, value, selected.value)
  }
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
    approvalNotice.value = ''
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
    <p v-if="approvalNotice" role="status" class="rounded-xl bg-blue-50 p-4 text-blue-800 dark:bg-blue-950/30 dark:text-blue-200">{{ approvalNotice }}</p>
    <template v-if="draft && document && fullDraft">
      <section class="card p-5" data-test="global-switch-card">
        <div class="flex items-center justify-between gap-4">
          <div class="min-w-0 space-y-2">
            <div class="flex flex-wrap items-center gap-2">
              <h3 class="font-semibold">{{ tr('globalSwitch') }}</h3>
              <span class="guard-policy-status" :class="fullDraft.enabled ? 'guard-policy-status-on' : 'guard-policy-status-off'">{{ tr(fullDraft.enabled ? 'enabled' : 'bypass') }}</span>
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">{{ tr('globalSwitchHint') }}</p>
          </div>
          <Toggle v-model="fullDraft.enabled" :disabled="busy || conflict" :aria-label="tr('globalSwitch')" data-test="global-switch" />
        </div>
      </section>
      <section class="card p-5 space-y-4" data-test="tenant-trust-card">
        <h3 class="font-semibold">{{ tr('tenantTrustTitle') }}</h3>
        <div class="flex items-center justify-between gap-4">
          <div class="min-w-0 space-y-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="text-sm font-medium">{{ tr('trustAllKeys') }}</span>
              <span class="guard-policy-status" :class="fullDraft.trust_all_api_keys ? 'guard-policy-status-on' : 'guard-policy-status-off'">{{ tr(fullDraft.trust_all_api_keys ? 'trustAllStatus' : 'allowlistStatus') }}</span>
            </div>
            <p class="text-sm text-gray-500 dark:text-gray-400">{{ tr('trustAllKeysHint') }}</p>
          </div>
          <Toggle v-model="fullDraft.trust_all_api_keys" :disabled="busy || conflict" :aria-label="tr('trustAllKeys')" data-test="trust-all-keys" />
        </div>
        <div v-if="!fullDraft.trust_all_api_keys" class="space-y-2">
          <label class="block text-sm font-medium" for="guard-trusted-key-ids">{{ tr('trustedKeyIDs') }}</label>
          <input id="guard-trusted-key-ids" :value="trustedKeyIDsText" :disabled="busy || conflict" :aria-invalid="!trustedKeyIDsValid" :aria-describedby="trustedKeyIDsValid ? 'guard-key-ids-hint' : 'guard-key-ids-error'" data-test="trusted-key-ids" class="input w-full" placeholder="1, 5" @input="updateTrustedKeys" />
          <p id="guard-key-ids-hint" class="text-sm text-gray-600 dark:text-gray-300">{{ tr('trustedKeyIDsHint') }}</p>
        </div>
        <p v-if="!trustedKeyIDsValid" id="guard-key-ids-error" role="alert" class="text-sm text-red-600 dark:text-red-300">{{ tr('trustedKeyIDsInvalid') }}</p>
      </section>
      <div class="guard-policy-platforms">
        <div class="guard-policy-tabs-shell">
          <div class="guard-policy-tabs-scroll" role="tablist" :aria-label="tr('platformConfiguration')">
            <button
              v-for="platform in GUARD_PLATFORMS"
              :id="`guard-platform-tab-${platform}`"
              :key="platform"
              type="button"
              role="tab"
              :aria-selected="selected === platform"
              aria-controls="guard-platform-panel"
              :tabindex="selected === platform ? 0 : -1"
              class="guard-policy-tab"
              :class="{ 'guard-policy-tab-active': selected === platform }"
              :disabled="busy || !!editor || importOpen"
              :data-test="`platform-${platform}`"
              @click="selected = platform"
              @keydown="handlePlatformKeydown($event, platform)"
            >
              <span class="guard-policy-tab-icon"><PlatformIcon :platform="platform" size="sm" aria-hidden="true" /></span>
              <span>{{ tr(platform) }}</span>
              <span class="guard-policy-status" :class="fullDraft.platforms[platform].enabled ? 'guard-policy-status-on' : 'guard-policy-status-off'">
                <span class="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
                {{ tr(fullDraft.platforms[platform].enabled ? 'enabled' : 'bypass') }}
              </span>
            </button>
          </div>
        </div>
        <div
          id="guard-platform-panel"
          role="tabpanel"
          tabindex="0"
          :aria-labelledby="`guard-platform-tab-${selected}`"
          class="guard-policy-tabpanel space-y-5"
        >
          <header class="space-y-3 px-1">
            <h2 class="flex items-center gap-2 text-lg font-semibold"><PlatformIcon :platform="selected" size="lg" aria-hidden="true" />{{ tr('platformTitle', { platform: tr(selected) }) }}</h2>
            <p class="text-sm text-gray-500 dark:text-gray-400">{{ tr('independent') }}</p>
            <p v-if="selected !== 'anthropic'" class="rounded-lg bg-blue-50 p-3 text-sm text-blue-800 dark:bg-blue-950/30 dark:text-blue-200">{{ tr('agentHint') }}</p>
          </header>
          <section class="card p-5">
            <div class="flex items-center justify-between gap-4">
              <div class="min-w-0 space-y-2">
                <div class="flex flex-wrap items-center gap-2">
                  <h3 class="font-semibold">{{ tr('platformSwitch') }}</h3>
                  <span class="guard-policy-status" :class="draft.enabled ? 'guard-policy-status-on' : 'guard-policy-status-off'">{{ tr(draft.enabled ? 'enabled' : 'bypass') }}</span>
                </div>
                <p class="text-sm text-gray-500 dark:text-gray-400">{{ tr('platformSwitchHint') }}</p>
              </div>
              <Toggle v-model="draft.enabled" :disabled="busy || conflict" :aria-label="tr('platformSwitch')" data-test="platform-switch" />
            </div>
            <p v-if="!draft.enabled || !fullDraft.enabled" role="status" class="mt-3 rounded-lg bg-amber-50 p-3 text-sm text-amber-800 dark:bg-amber-950/30 dark:text-amber-200">{{ tr('disabledDraft') }}</p>
          </section>
          <section class="card p-5" :class="{ 'opacity-60': !fullDraft?.enabled || !draft.enabled }" data-test="exclusive-lease-card">
            <div class="flex items-center justify-between gap-4">
              <div class="min-w-0 space-y-2">
                <h3 class="font-semibold">{{ tr('exclusiveLease') }}</h3>
                <p class="text-sm text-gray-500 dark:text-gray-400">{{ tr('exclusiveLeaseHint') }}</p>
                <p role="status" class="text-sm font-medium">{{ tr(draft.exclusive_lease ? 'exclusiveMode' : 'sharedMode') }}</p>
              </div>
              <Toggle v-model="draft.exclusive_lease" :disabled="busy || conflict || !draft.enabled || !fullDraft?.enabled" :aria-label="tr('exclusiveLease')" data-test="exclusive-lease-switch" />
            </div>
          </section>
          <section
            v-if="selected === 'antigravity'"
            class="card space-y-3 p-5"
            :class="{ 'opacity-60': !fullDraft?.enabled || !draft.enabled }"
            data-test="official-client-only-card"
          >
            <div class="flex items-center justify-between gap-4">
              <div class="min-w-0 space-y-2">
                <div class="flex flex-wrap items-center gap-2">
                  <h3 class="font-semibold">{{ tr('officialClientOnly') }}</h3>
                  <span
                    class="guard-policy-status"
                    :class="draft.official_client_only && draft.enabled && fullDraft?.enabled ? 'guard-policy-status-on' : 'guard-policy-status-off'"
                  >{{ tr(draft.official_client_only && draft.enabled && fullDraft?.enabled ? 'enabled' : 'off') }}</span>
                </div>
                <p class="text-sm text-gray-500 dark:text-gray-400">{{ tr('officialClientOnlyHint') }}</p>
                <p role="status" class="text-sm font-medium">
                  {{ tr(!draft.enabled || !fullDraft?.enabled ? 'disabledDraft' : draft.official_client_only ? 'officialClientOnlyOn' : 'officialClientOnlyOff') }}
                </p>
                <p v-if="draft.official_client_only && fullDraft?.trust_all_api_keys" class="rounded-md bg-amber-50 p-2 text-sm text-amber-800 dark:bg-amber-950/30 dark:text-amber-200">
                  {{ tr('officialClientTrustAllWarning') }}
                </p>
              </div>
              <Toggle
                v-model="draft.official_client_only"
                :disabled="busy || conflict || !draft.enabled || !fullDraft?.enabled"
                :aria-label="tr('officialClientOnly')"
                data-test="official-client-only-switch"
              />
            </div>
            <details
              class="rounded-xl border border-gray-200 bg-gray-50/80 p-3 text-xs dark:border-dark-700 dark:bg-dark-800/60"
              data-test="official-client-gateway-hint"
            >
              <summary class="cursor-pointer font-medium text-gray-700 dark:text-gray-200">
                {{ tr('officialClientGatewayHintTitle') }}
              </summary>
              <p class="mt-2 text-gray-600 dark:text-gray-300">
                {{ tr('officialClientGatewayHintDesc') }}
              </p>
              <pre class="mt-2 overflow-x-auto rounded-lg bg-gray-900 p-3 font-mono text-xs text-gray-100">{{ officialClientGatewayOverride }}</pre>
            </details>
          </section>
          <fieldset :disabled="busy || conflict" class="space-y-5">
            <section class="card p-5" :class="{ 'opacity-60': !draft.enabled || !fullDraft.enabled }">
              <h2 class="text-lg font-semibold">{{ tr('presets') }}</h2>
              <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">
                {{ tr('scope') }} · {{ tr('version', { version: document.version }) }} ·
                {{ document.updated_by }} · {{ document.updated_at }}
              </p>
              <div class="mt-4 max-w-md">
                <Select
                  :model-value="draft.preset"
                  :options="presetOptions"
                  :disabled="busy || conflict"
                  :searchable="false"
                  :aria-label="tr('presets')"
                  aria-describedby="guard-preset-hint"
                  data-test="preset-select"
                  @update:model-value="preset"
                />
              </div>
              <p id="guard-preset-hint" class="mt-3 text-sm text-gray-600 dark:text-gray-300">{{ presetHint }}</p>
              <div class="mt-5 border-t border-gray-200 pt-4 dark:border-dark-700" data-test="thresholds">
                <h3 class="text-sm font-semibold">{{ tr('advanced') }}</h3>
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
                  />
                    <span v-if="!draft.exclusive_lease && ['tenant_cap', 'max_accounts_per_tenant', 'idle_ttl_seconds', 'reclaim_idle_seconds'].includes(key)" class="mt-1 block text-xs text-amber-700 dark:text-amber-300" data-test="shared-threshold-hint">{{ tr('sharedThresholdHint') }}</span>
                  </label>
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
              </div>
              <p v-if="!durationsValid" role="alert" class="mt-3 text-sm text-red-600 dark:text-red-300">{{ tr('durationInvalid') }}</p>
            </section>
            <details class="card space-y-3 p-5">
              <summary class="cursor-pointer font-semibold">{{ tr('offlineAdvanced') }}</summary>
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
            </details>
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
          </fieldset>
        </div>
      </div>
      <fieldset :disabled="busy || conflict">
        <section id="guard-policy-save-section" ref="saveSection" tabindex="-1" aria-labelledby="guard-policy-save-title" class="card guard-policy-save-section space-y-4 p-5">
          <h2 id="guard-policy-save-title" class="text-lg font-semibold">{{ tr('sandbox') }}</h2>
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
      <div v-if="hasUnsavedChanges || conflict" class="guard-policy-save-dock" data-test="unsaved-changes">
        <div class="min-w-0" role="status" aria-live="polite">
          <p class="text-sm font-semibold">{{ tr('unsavedChanges') }}</p>
          <p class="mt-1 text-xs text-gray-600 dark:text-gray-300">{{ draftStatus }}</p>
        </div>
        <button type="button" class="btn btn-primary shrink-0" data-test="review-save" :disabled="busy" @click="conflict ? load() : reviewAndSave()">{{ tr(conflict ? 'reload' : 'reviewAndSave') }}</button>
      </div>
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

<style scoped>
.guard-policy-tabs-shell {
  @apply rounded-2xl border border-gray-200 bg-gray-50/80 p-1.5 shadow-sm dark:border-dark-700 dark:bg-dark-900;
}
.guard-policy-tabs-scroll {
  @apply flex items-stretch gap-1 overflow-x-auto;
}
.guard-policy-tab {
  @apply relative flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-xl border border-transparent px-4 py-3 text-sm font-medium text-gray-600 transition-colors hover:bg-white/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-500 focus-visible:ring-inset disabled:cursor-not-allowed disabled:opacity-50 dark:text-gray-300 dark:hover:bg-dark-700;
}
@media (min-width: 1024px) {
  .guard-policy-tab { @apply flex-1; }
}
.guard-policy-tab-active {
  @apply border-primary-200 bg-white text-primary-700 shadow-sm dark:border-primary-400/30 dark:bg-dark-700 dark:text-primary-200;
}
.guard-policy-tab-active::after {
  position: absolute;
  right: 0.75rem;
  bottom: 0.25rem;
  left: 0.75rem;
  height: 2px;
  border-radius: 9999px;
  content: '';
  background: linear-gradient(90deg, #14b8a6, #0ea5e9);
}
.guard-policy-tab-icon {
  @apply flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-gray-100 text-gray-500 dark:bg-dark-800 dark:text-gray-400;
}
.guard-policy-tab-active .guard-policy-tab-icon {
  @apply bg-primary-50 text-primary-600 dark:bg-primary-400/10 dark:text-primary-300;
}
.guard-policy-tabpanel {
  @apply mt-3 rounded-2xl border border-gray-200 bg-gray-50/50 p-3 dark:border-dark-700 dark:bg-dark-900/50 sm:p-5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-500;
}
.guard-policy-status {
  @apply inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-medium;
}
.guard-policy-status-on {
  @apply bg-emerald-50 text-emerald-700 dark:bg-emerald-400/10 dark:text-emerald-300;
}
.guard-policy-status-off {
  @apply bg-gray-100 text-gray-600 dark:bg-dark-700 dark:text-gray-300;
}
.guard-policy-save-section {
  scroll-margin-top: 6rem;
}
.guard-policy-save-dock {
  @apply sticky bottom-3 z-20 ml-auto flex max-w-2xl flex-wrap items-center justify-between gap-3 rounded-2xl border border-primary-200 bg-white/95 p-4 shadow-lg backdrop-blur-xl dark:border-primary-400/30 dark:bg-dark-800/95 sm:flex-nowrap;
}
</style>
