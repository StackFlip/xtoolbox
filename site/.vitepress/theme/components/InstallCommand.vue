<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { trackEvent } from '../analytics'

type ChannelId = 'stable' | 'nightly'

const channel = ref<ChannelId>('stable')
const strictMinisign = ref(false)
const copied = ref(false)
const codeWrapRef = ref<HTMLElement | null>(null)
const hasOverflow = ref(false)
let resetTimer: ReturnType<typeof setTimeout> | undefined
let resizeObserver: ResizeObserver | undefined

function updateOverflow() {
  const el = codeWrapRef.value
  if (!el) {
    hasOverflow.value = false
    return
  }
  const atEnd = el.scrollLeft + el.clientWidth >= el.scrollWidth - 2
  hasOverflow.value = el.scrollWidth > el.clientWidth + 2 && !atEnd
}

onMounted(() => {
  updateOverflow()
  if (typeof ResizeObserver !== 'undefined' && codeWrapRef.value) {
    resizeObserver = new ResizeObserver(updateOverflow)
    resizeObserver.observe(codeWrapRef.value)
  }
})

onBeforeUnmount(() => {
  if (resetTimer) clearTimeout(resetTimer)
  resizeObserver?.disconnect()
})

const command = computed(() => {
  const envParts: string[] = []
  if (channel.value === 'nightly') {
    envParts.push('XTOOLBOX_CHANNEL=nightly')
  }
  if (strictMinisign.value) {
    envParts.push('XTOOLBOX_REQUIRE_SIGNATURE=1')
  }
  const suffix = envParts.length > 0 ? `${envParts.join(' ')} sh` : 'sh'
  return `curl -fsSL https://xtoolbox.dev/install.sh | ${suffix}`
})

const note = computed(() => {
  if (strictMinisign.value) {
    return channel.value === 'nightly'
      ? 'Nightly channel · fails closed unless minisign is on PATH and SHA256SUMS.minisig verifies.'
      : 'Stable channel · fails closed unless minisign is on PATH and SHA256SUMS.minisig verifies.'
  }
  return channel.value === 'nightly'
    ? 'Nightly builds from main · static musl on Linux (x86_64, aarch64) · native macOS.'
    : 'Static musl on Linux (x86_64, aarch64) · native macOS (Apple Silicon & Intel).'
})

function setChannel(next: ChannelId) {
  channel.value = next
  copied.value = false
}

function toggleStrict() {
  strictMinisign.value = !strictMinisign.value
  copied.value = false
}

watch(command, async () => {
  await nextTick()
  if (codeWrapRef.value) {
    codeWrapRef.value.scrollLeft = 0
  }
  updateOverflow()
})

async function copyCommand() {
  const text = command.value
  let didCopy = false
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      didCopy = true
    }
  } catch {
    didCopy = false
  }
  if (!didCopy) {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    document.body.appendChild(textarea)
    textarea.select()
    try {
      didCopy = document.execCommand('copy')
    } catch {
      didCopy = false
    }
    document.body.removeChild(textarea)
  }
  copied.value = didCopy
  if (resetTimer) clearTimeout(resetTimer)
  if (didCopy) {
    trackEvent('install_command_copied', {
      channel: channel.value,
      strict_minisign: strictMinisign.value,
    })
    resetTimer = setTimeout(() => {
      copied.value = false
    }, 1800)
  }
}
</script>

<template>
  <div class="xt-install" role="region" aria-label="Install xtoolbox">
    <div class="xt-install-controls">
      <div class="xt-install-tabs" role="group" aria-label="Release channel">
        <button
          type="button"
          class="xt-install-tab"
          :aria-pressed="channel === 'stable'"
          :class="{ active: channel === 'stable' }"
          @click="setChannel('stable')"
        >
          Stable
        </button>
        <button
          type="button"
          class="xt-install-tab"
          :aria-pressed="channel === 'nightly'"
          :class="{ active: channel === 'nightly' }"
          @click="setChannel('nightly')"
        >
          Nightly
        </button>
      </div>

      <button
        type="button"
        class="xt-install-toggle"
        :aria-pressed="strictMinisign"
        :class="{ active: strictMinisign }"
        @click="toggleStrict"
      >
        <span class="xt-toggle-check" aria-hidden="true">
          <svg
            v-if="strictMinisign"
            width="11"
            height="11"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="3"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <polyline points="20 6 9 17 4 12" />
          </svg>
        </span>
        <span>Strict minisign</span>
      </button>
    </div>

    <div class="xt-install-bar">
      <div
        ref="codeWrapRef"
        class="xt-install-code-wrap"
        :class="{ 'has-overflow': hasOverflow }"
        tabindex="0"
        role="group"
        aria-label="Install shell command"
        @scroll="updateOverflow"
      >
        <code class="xt-install-code"><span class="xt-install-prompt" aria-hidden="true">$</span> {{ command }}</code>
      </div>
      <button
        type="button"
        class="xt-install-copy"
        :class="{ copied }"
        :aria-label="copied ? 'Copied install command' : 'Copy install command'"
        @click="copyCommand"
      >
        <svg
          v-if="!copied"
          width="15"
          height="15"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2"
          stroke-linecap="round"
          stroke-linejoin="round"
          aria-hidden="true"
        >
          <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
          <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
        </svg>
        <svg
          v-else
          width="15"
          height="15"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.2"
          stroke-linecap="round"
          stroke-linejoin="round"
          aria-hidden="true"
        >
          <polyline points="20 6 9 17 4 12" />
        </svg>
        <span class="xt-copy-label">{{ copied ? 'Copied' : 'Copy' }}</span>
      </button>
    </div>

    <p class="xt-install-note" aria-live="polite">
      {{ note }}
    </p>
  </div>
</template>

<style scoped>
.xt-install {
  width: 100%;
  max-width: 760px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 9px;
}

.xt-install-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 8px;
}

/* Apple-style segmented control */
.xt-install-tabs {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border-radius: 999px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
}

.xt-install-tab {
  appearance: none;
  border: 0;
  background: transparent;
  color: var(--vp-c-text-2);
  font-family: var(--vp-font-family-base);
  font-size: 13px;
  font-weight: 560;
  letter-spacing: 0;
  line-height: 1;
  min-height: 30px;
  padding: 0 14px;
  border-radius: 999px;
  cursor: pointer;
  transition: background-color 0.16s ease, color 0.16s ease, transform 100ms ease-out;
}

.xt-install-tab:hover {
  color: var(--vp-c-text-1);
}

.xt-install-tab:active {
  transform: scale(0.97);
}

.xt-install-tab.active {
  background: var(--xt-seg-active-bg);
  color: var(--vp-c-text-1);
  box-shadow: var(--xt-seg-active-shadow);
}

.xt-install-toggle {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-height: 36px;
  padding: 0 13px 0 10px;
  border-radius: 999px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
  color: var(--vp-c-text-2);
  font-family: var(--vp-font-family-base);
  font-size: 13px;
  font-weight: 560;
  letter-spacing: 0;
  cursor: pointer;
  transition:
    background-color 0.16s ease,
    border-color 0.16s ease,
    color 0.16s ease,
    transform 100ms ease-out;
}

.xt-install-toggle:hover {
  color: var(--vp-c-text-1);
  border-color: var(--xt-hairline-strong);
}

.xt-install-toggle:active {
  transform: scale(0.97);
}

.xt-install-toggle.active {
  background: var(--xt-seg-active-bg);
  border-color: var(--xt-hairline-strong);
  color: var(--vp-c-text-1);
  box-shadow: var(--xt-seg-active-shadow);
}

.xt-toggle-check {
  display: inline-grid;
  place-items: center;
  width: 16px;
  height: 16px;
  border-radius: 999px;
  border: 1.5px solid var(--xt-hairline-strong);
  color: #ffffff;
  transition: background-color 0.14s ease, border-color 0.14s ease;
}

.xt-install-toggle.active .xt-toggle-check {
  background: var(--vp-c-brand-1);
  border-color: var(--vp-c-brand-1);
}

.xt-install-bar {
  width: 100%;
  min-width: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 9px 9px 16px;
  border-radius: 14px;
  background: var(--xt-install-bg);
  border: 1px solid var(--xt-install-border);
  box-shadow: var(--xt-shadow-sm);
  text-align: left;
}

.xt-install-code-wrap {
  min-width: 0;
  flex: 1;
  overflow-x: auto;
  scrollbar-width: none;
  border-radius: 6px;
}

.xt-install-code-wrap::-webkit-scrollbar {
  display: none;
}

.xt-install-code-wrap:focus-visible {
  outline: 2px solid var(--vp-c-brand-1);
  outline-offset: 2px;
}

.xt-install-code-wrap.has-overflow {
  padding-right: 14px;
  mask-image: linear-gradient(to right, #000 calc(100% - 20px), transparent);
  -webkit-mask-image: linear-gradient(to right, #000 calc(100% - 20px), transparent);
}

.xt-install-code {
  display: inline-block;
  font-family: var(--vp-font-family-mono);
  font-size: 13px;
  line-height: 1.5;
  letter-spacing: 0;
  color: var(--xt-install-text);
  white-space: nowrap;
  user-select: all;
  background: transparent;
  padding: 0;
}

.xt-install-prompt {
  color: var(--vp-c-brand-1);
  user-select: none;
  margin-right: 6px;
}

.xt-install-copy {
  appearance: none;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-height: 34px;
  padding: 0 13px;
  border-radius: 999px;
  border: 1px solid var(--xt-install-copy-border);
  background: var(--xt-install-copy-bg);
  color: var(--xt-install-copy-text);
  font-family: var(--vp-font-family-base);
  font-size: 12.5px;
  font-weight: 560;
  letter-spacing: 0;
  cursor: pointer;
  transition: background-color 0.14s ease, border-color 0.14s ease, transform 100ms ease-out;
}

.xt-install-copy:hover {
  background: var(--xt-install-copy-hover);
  border-color: var(--xt-hairline-strong);
}

.xt-install-copy:active {
  transform: scale(0.96);
}

.xt-install-copy.copied {
  background: rgba(63, 174, 98, 0.16);
  border-color: rgba(63, 174, 98, 0.45);
  color: #1f7a3f;
}

.dark .xt-install-copy.copied {
  color: #9be7b0;
}

.xt-install-copy:focus-visible,
.xt-install-tab:focus-visible,
.xt-install-toggle:focus-visible {
  outline: 2px solid var(--vp-c-brand-1);
  outline-offset: 2px;
}

.xt-install-note {
  margin: 0;
  min-height: 19px;
  font-size: 13px;
  line-height: 1.45;
  letter-spacing: 0;
  color: var(--vp-c-text-3);
}

@media (max-width: 560px) {
  .xt-install-bar {
    padding: 8px 8px 8px 13px;
    align-items: center;
  }

  .xt-install-code {
    font-size: 12px;
  }

  .xt-install-note {
    min-height: 38px;
  }

  .xt-install-copy {
    width: 36px;
    height: 36px;
    padding: 0;
  }

  .xt-copy-label {
    display: none;
  }
}
</style>
