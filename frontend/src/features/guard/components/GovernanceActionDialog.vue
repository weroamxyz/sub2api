<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { guardAPI } from '../api'
import { lockBodyScroll } from '../overlay'
import type { ActionResult, ActionTarget } from '../types'
const props = defineProps<{ target: ActionTarget | null }>()
const emit = defineEmits<{ close: []; completed: [result: ActionResult]; stale: [] }>()
const { t } = useI18n()
const reason = ref('')
const error = ref('')
const busy = ref(false)
const conflict = ref(false)
const dialog = ref<HTMLElement>()
let previousFocus: HTMLElement | null = null
let releaseScrollLock: (() => void) | undefined
watch(
  () => props.target,
  async (target) => {
    reason.value = ''
    error.value = ''
    conflict.value = false
    if (target) {
      previousFocus = document.activeElement as HTMLElement
      releaseScrollLock ??= lockBodyScroll()
      await nextTick()
      dialog.value?.querySelector('textarea')?.focus()
    } else {
      releaseScrollLock?.()
      releaseScrollLock = undefined
      previousFocus?.focus()
    }
  },
  { immediate: true }
)
function close() {
  if (!busy.value) emit('close')
}
function keydown(event: KeyboardEvent) {
  if (!props.target) return
  if (event.key === 'Escape') {
    event.stopPropagation()
    close()
  }
  if (event.key === 'Tab') {
    const nodes = dialog.value?.querySelectorAll<HTMLElement>('button:not(:disabled),textarea:not(:disabled)')
    if (!nodes?.length) return
    const first = nodes[0],
      last = nodes[nodes.length - 1]
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault()
      last.focus()
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault()
      first.focus()
    }
  }
}
async function submit() {
  const target = props.target
  if (!target || Array.from(reason.value.trim()).length < 3 || busy.value || conflict.value) return
  busy.value = true
  error.value = ''
  try {
    const result = await guardAPI.applyGovernanceAction(target.kind, target.id, {
      reason: reason.value.trim(),
      expected_version: target.version,
    })
    emit('completed', result)
  } catch (err) {
    conflict.value = (err as { status?: number })?.status === 409
    error.value = conflict.value ? t('admin.guard.actionConflict') : t('admin.guard.actionFailed')
    if (conflict.value) emit('stale')
  } finally {
    busy.value = false
  }
}
onBeforeUnmount(() => {
  releaseScrollLock?.()
  previousFocus?.focus()
})
</script>
<template>
  <Teleport to="body">
    <div
      v-if="target"
      class="fixed inset-0 z-[80] flex items-center justify-center bg-black/50 p-4"
      data-test="action-overlay"
      @click.self="close"
      @keydown="keydown"
    >
      <section
        ref="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="guard-action-title"
        class="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl dark:bg-dark-900 dark:text-gray-100"
      >
        <h2 id="guard-action-title" class="text-lg font-semibold">
          {{ t(`admin.guard.actions.${target.kind}`) }}
        </h2>
        <p class="mt-2 break-all text-sm">
          {{ target.label }}<template v-if="target.kind !== 'lease'"> · v{{ target.version }}</template>
        </p>
        <p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
          {{ t(target.kind === 'lease' ? 'admin.guard.runtime.releaseHint' : 'admin.guard.actionHint') }}
        </p>
        <form class="mt-4" @submit.prevent="submit">
          <label class="block text-sm"
            >{{ t('admin.guard.reason')
            }}<textarea
              v-model="reason"
              class="input mt-2 min-h-24 w-full"
              required
              minlength="3"
              maxlength="1000"
              :disabled="busy"
              :aria-label="t('admin.guard.reason')"
            />
          </label>
          <p v-if="error" role="alert" class="mt-3 text-sm text-red-600 dark:text-red-300">{{ error }}</p>
          <div class="mt-5 flex justify-end gap-2">
            <button type="button" class="btn btn-secondary" :disabled="busy" @click="close">
              {{ t('admin.guard.cancel') }}</button
            ><button
              class="btn btn-primary"
              type="submit"
              :disabled="Array.from(reason.trim()).length < 3 || busy || conflict"
              data-test="confirm-action"
            >
              {{ busy ? t('admin.guard.loading') : t('admin.guard.confirm') }}
            </button>
          </div>
        </form>
      </section>
    </div>
  </Teleport>
</template>
