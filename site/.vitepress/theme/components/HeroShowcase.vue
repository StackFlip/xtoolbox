<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { trackEvent } from '../analytics'

const AUTOPLAY_MS = 6000

type SlideId = 'build' | 'live'

interface Slide {
  id: SlideId
  step: string
  tabLabel: string
  meta: string
  slug: string
  alt: string
  captionTitle: string
  caption: string
  nextLabel: string
}

const slides: readonly Slide[] = [
  {
    id: 'build',
    step: '1',
    tabLabel: 'Build & boot',
    meta: 'Linux x86_64 · xdev run:ios',
    slug: 'hero-linux-build',
    alt: 'Linux terminal running uname -sm and xdev run:ios beside a booted iOS 26.5 Simulator home screen in xsim viewer',
    captionTitle: 'One command from a Linux terminal',
    caption:
      'Run xdev run:ios on Linux x86_64 to compile your app and target a booted iOS 26.5 simulator running in xsim.',
    nextLabel: 'Next: Live app + Metro →',
  },
  {
    id: 'live',
    step: '2',
    tabLabel: 'Live app + Metro',
    meta: 'Bluesky · Metro :8081',
    slug: 'hero-linux-sim',
    alt: 'Metro bundler serving Bluesky on Linux beside the live Bluesky iOS app running in xsim viewer',
    captionTitle: 'Real iOS apps with live Metro hot reload',
    caption:
      'Bluesky built on Linux, launched on xsim, and running live over Metro on 127.0.0.1:8081 with Apple simctl parity.',
    nextLabel: '← Back: Build & boot',
  },
] as const

const discovered = import.meta.glob('../../../screenshots/*.{avif,webp,png}', {
  eager: true,
  import: 'default',
}) as Record<string, string>

function findAsset(baseName: string): string {
  for (const ext of ['avif', 'webp', 'png']) {
    const key = `../../../screenshots/${baseName}.${ext}`
    if (discovered[key]) {
      return discovered[key]
    }
  }
  return ''
}

const slideSrcs = computed<Record<SlideId, string>>(() => ({
  build: findAsset(slides[0].slug),
  live: findAsset(slides[1].slug),
}))

const activeId = ref<SlideId>('build')
const tabButtons = ref<HTMLButtonElement[]>([])
const showcaseRef = ref<HTMLElement | null>(null)

const mounted = ref(false)
const manualPaused = ref(false)
const isHovered = ref(false)
const isFocused = ref(false)
const isPageHidden = ref(false)
const isInView = ref(true)
const prefersReducedMotion = ref(false)
const cycleKey = ref(0)

const activeSlide = computed(() => slides.find((s) => s.id === activeId.value) ?? slides[0])
const otherSlide = computed(() => slides.find((s) => s.id !== activeId.value) ?? slides[1])
const autoplayAvailable = computed(() => mounted.value && !prefersReducedMotion.value)
const isPaused = computed(
  () =>
    !autoplayAvailable.value ||
    manualPaused.value ||
    isHovered.value ||
    isFocused.value ||
    isPageHidden.value ||
    !isInView.value,
)

let timer: ReturnType<typeof setTimeout> | undefined
let remainingMs = AUTOPLAY_MS
let startedAt = 0
let motionMedia: MediaQueryList | undefined
let intersectionObserver: IntersectionObserver | undefined

function clearTimer() {
  if (timer !== undefined) {
    clearTimeout(timer)
    timer = undefined
  }
}

function startTimer() {
  if (timer !== undefined || isPaused.value) return
  startedAt = Date.now()
  timer = setTimeout(advanceAuto, Math.max(50, remainingMs))
}

function pauseTimer() {
  if (timer === undefined) return
  clearTimer()
  remainingMs = Math.max(0, remainingMs - (Date.now() - startedAt))
}

function resetCycle() {
  clearTimer()
  remainingMs = AUTOPLAY_MS
  cycleKey.value += 1
  if (!isPaused.value) {
    startTimer()
  }
}

function advanceAuto() {
  clearTimer()
  activeId.value = otherSlide.value.id
  resetCycle()
}

function selectSlide(id: SlideId) {
  if (id !== activeId.value) {
    activeId.value = id
    trackEvent('hero_showcase_switched', { slide: id })
  }
  resetCycle()
}

function toggleManualPause() {
  manualPaused.value = !manualPaused.value
}

function onFocusOut(event: FocusEvent) {
  const next = event.relatedTarget as Node | null
  if (!next || !showcaseRef.value?.contains(next)) {
    isFocused.value = false
  }
}

function onVisibilityChange() {
  isPageHidden.value = document.hidden
}

function onMotionChange(event: MediaQueryListEvent) {
  prefersReducedMotion.value = event.matches
}

watch(isPaused, (paused) => {
  if (paused) {
    pauseTimer()
  } else {
    startTimer()
  }
})

onMounted(() => {
  mounted.value = true
  isPageHidden.value = document.hidden
  motionMedia = window.matchMedia('(prefers-reduced-motion: reduce)')
  prefersReducedMotion.value = motionMedia.matches
  motionMedia.addEventListener('change', onMotionChange)
  document.addEventListener('visibilitychange', onVisibilityChange)

  if (typeof IntersectionObserver !== 'undefined' && showcaseRef.value) {
    intersectionObserver = new IntersectionObserver(
      (entries) => {
        const entry = entries[0]
        if (entry) {
          isInView.value = entry.isIntersecting
        }
      },
      { threshold: 0.25 },
    )
    intersectionObserver.observe(showcaseRef.value)
  }

  startTimer()
})

onBeforeUnmount(() => {
  clearTimer()
  motionMedia?.removeEventListener('change', onMotionChange)
  document.removeEventListener('visibilitychange', onVisibilityChange)
  intersectionObserver?.disconnect()
})

function onTabKeydown(event: KeyboardEvent, index: number) {
  let nextIndex: number | null = null
  if (event.key === 'ArrowRight') {
    nextIndex = (index + 1) % slides.length
  } else if (event.key === 'ArrowLeft') {
    nextIndex = (index - 1 + slides.length) % slides.length
  } else if (event.key === 'Home') {
    nextIndex = 0
  } else if (event.key === 'End') {
    nextIndex = slides.length - 1
  }

  if (nextIndex !== null) {
    event.preventDefault()
    selectSlide(slides[nextIndex].id)
    tabButtons.value[nextIndex]?.focus()
  }
}
</script>

<template>
  <figure
    ref="showcaseRef"
    class="xt-hero-showcase"
    @mouseenter="isHovered = true"
    @mouseleave="isHovered = false"
    @focusin="isFocused = true"
    @focusout="onFocusOut"
  >
    <div class="xt-showcase-window">
      <div class="xt-showcase-bar">
        <div class="xt-showcase-tabs" role="tablist" aria-label="Linux simulator showcase views">
          <button
            v-for="(slide, index) in slides"
            :id="`xt-showcase-tab-${slide.id}`"
            :key="slide.id"
            ref="tabButtons"
            type="button"
            role="tab"
            class="xt-showcase-tab"
            :class="{ active: activeId === slide.id }"
            :aria-selected="activeId === slide.id"
            :aria-controls="`xt-showcase-panel-${slide.id}`"
            :tabindex="activeId === slide.id ? 0 : -1"
            @click="selectSlide(slide.id)"
            @keydown="onTabKeydown($event, index)"
          >
            <span class="xt-showcase-step" aria-hidden="true">{{ slide.step }}</span>
            <span>{{ slide.tabLabel }}</span>
          </button>
        </div>

        <div class="xt-showcase-right">
          <span class="xt-showcase-meta">{{ activeSlide.meta }}</span>
          <button
            v-if="autoplayAvailable"
            type="button"
            class="xt-showcase-playpause"
            :aria-pressed="manualPaused"
            :aria-label="manualPaused ? 'Resume slideshow autoplay' : 'Pause slideshow autoplay'"
            :title="manualPaused ? 'Resume autoplay' : 'Pause autoplay'"
            @click="toggleManualPause"
          >
            <svg
              v-if="!manualPaused"
              width="11"
              height="11"
              viewBox="0 0 24 24"
              fill="currentColor"
              aria-hidden="true"
            >
              <rect x="6" y="5" width="4" height="14" rx="1" />
              <rect x="14" y="5" width="4" height="14" rx="1" />
            </svg>
            <svg
              v-else
              width="11"
              height="11"
              viewBox="0 0 24 24"
              fill="currentColor"
              aria-hidden="true"
            >
              <polygon points="7,5 20,12 7,19" />
            </svg>
          </button>
        </div>

        <div v-if="autoplayAvailable" class="xt-showcase-progress" aria-hidden="true">
          <span
            :key="cycleKey"
            class="xt-showcase-progress-fill"
            :class="{ paused: isPaused }"
          />
        </div>
      </div>

      <div class="xt-showcase-viewport">
        <div
          v-for="(slide, index) in slides"
          :id="`xt-showcase-panel-${slide.id}`"
          :key="slide.id"
          role="tabpanel"
          class="xt-showcase-panel"
          :class="{ active: activeId === slide.id }"
          :aria-labelledby="`xt-showcase-tab-${slide.id}`"
          :aria-hidden="activeId !== slide.id"
        >
          <img
            v-if="slideSrcs[slide.id]"
            :src="slideSrcs[slide.id]"
            :alt="slide.alt"
            width="1920"
            height="1048"
            loading="eager"
            :fetchpriority="index === 0 ? 'high' : 'auto'"
            :decoding="index === 0 ? 'sync' : 'async'"
            class="xt-showcase-img"
          />
        </div>
      </div>
    </div>

    <figcaption class="xt-showcase-caption">
      <div class="xt-showcase-caption-copy">
        <div class="xt-shot-caption-title">{{ activeSlide.captionTitle }}</div>
        <p class="xt-shot-caption-guide">{{ activeSlide.caption }}</p>
      </div>

      <button
        type="button"
        class="xt-showcase-swap"
        @click="selectSlide(otherSlide.id)"
      >
        {{ activeSlide.nextLabel }}
      </button>
    </figcaption>
  </figure>
</template>

<style scoped>
.xt-hero-showcase {
  margin: 0;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
  text-align: left;
}

.xt-showcase-window {
  min-width: 0;
  border-radius: 18px;
  overflow: hidden;
  background: #101114;
  border: 1px solid var(--xt-hairline);
  box-shadow: var(--xt-shadow-window);
}

.xt-showcase-bar {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 46px;
  padding: 7px 14px 7px 10px;
  background: var(--xt-surface);
  border-bottom: 1px solid var(--xt-hairline);
}

.xt-showcase-right {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.xt-showcase-playpause {
  appearance: none;
  display: inline-grid;
  place-items: center;
  width: 28px;
  height: 28px;
  padding: 0;
  border-radius: 999px;
  border: 1px solid var(--xt-hairline);
  background: var(--xt-surface-elevated);
  color: var(--vp-c-text-2);
  cursor: pointer;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease,
    color 0.15s ease,
    transform 100ms ease-out;
}

.xt-showcase-playpause:hover {
  color: var(--vp-c-text-1);
  background: var(--xt-surface-hover);
  border-color: var(--xt-hairline-strong);
}

.xt-showcase-playpause:active {
  transform: scale(0.95);
}

.xt-showcase-progress {
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  overflow: hidden;
  pointer-events: none;
}

.xt-showcase-progress-fill {
  display: block;
  width: 100%;
  height: 100%;
  background: var(--vp-c-brand-1);
  opacity: 0.72;
  transform-origin: left center;
  animation: xt-showcase-progress 6000ms linear forwards;
}

.xt-showcase-progress-fill.paused {
  animation-play-state: paused;
}

@keyframes xt-showcase-progress {
  from {
    transform: scaleX(0);
  }
  to {
    transform: scaleX(1);
  }
}

.xt-showcase-tabs {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border-radius: 999px;
  background: var(--xt-surface-elevated);
  border: 1px solid var(--xt-hairline);
}

.xt-showcase-tab {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  border: 0;
  background: transparent;
  color: var(--vp-c-text-2);
  font-family: var(--vp-font-family-base);
  font-size: 13px;
  font-weight: 560;
  letter-spacing: -0.005em;
  line-height: 1;
  min-height: 30px;
  padding: 0 13px 0 8px;
  border-radius: 999px;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color 0.16s ease, color 0.16s ease, transform 100ms ease-out;
}

.xt-showcase-tab:hover {
  color: var(--vp-c-text-1);
}

.xt-showcase-tab:active {
  transform: scale(0.97);
}

.xt-showcase-tab.active {
  background: var(--xt-seg-active-bg);
  color: var(--vp-c-text-1);
  box-shadow: var(--xt-seg-active-shadow);
}

.xt-showcase-step {
  display: inline-grid;
  place-items: center;
  width: 18px;
  height: 18px;
  border-radius: 999px;
  background: var(--xt-hairline);
  color: var(--vp-c-text-2);
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  font-weight: 600;
  transition: background-color 0.16s ease, color 0.16s ease;
}

.xt-showcase-tab.active .xt-showcase-step {
  background: var(--vp-c-brand-1);
  color: #ffffff;
}

.xt-showcase-meta {
  font-family: var(--vp-font-family-mono);
  font-size: 12px;
  letter-spacing: 0;
  color: var(--vp-c-text-3);
  white-space: nowrap;
}

.xt-showcase-viewport {
  position: relative;
  width: 100%;
  aspect-ratio: 1920 / 1048;
  background: #101114;
  overflow: hidden;
}

.xt-showcase-panel {
  position: absolute;
  inset: 0;
  opacity: 0;
  pointer-events: none;
  z-index: 0;
  transition: opacity 220ms ease;
}

.xt-showcase-panel.active {
  opacity: 1;
  pointer-events: auto;
  z-index: 1;
}

.xt-showcase-img {
  display: block;
  width: 100%;
  height: 100%;
  object-fit: cover;
}

.xt-showcase-caption {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  padding-inline: 2px;
}

.xt-showcase-caption-copy {
  min-width: 0;
}

.xt-shot-caption-title {
  font-size: 14.5px;
  font-weight: 630;
  letter-spacing: -0.015em;
  color: var(--vp-c-text-1);
}

.xt-shot-caption-guide {
  margin: 4px 0 0;
  font-size: 13.5px;
  line-height: 1.5;
  letter-spacing: 0;
  color: var(--vp-c-text-2);
}

.xt-showcase-swap {
  appearance: none;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  min-height: 32px;
  padding: 0 13px;
  border-radius: 999px;
  border: 1px solid var(--xt-hairline);
  background: var(--xt-surface);
  color: var(--vp-c-text-1);
  font-family: var(--vp-font-family-base);
  font-size: 12.5px;
  font-weight: 560;
  letter-spacing: -0.005em;
  white-space: nowrap;
  cursor: pointer;
  transition:
    background-color 0.15s ease,
    border-color 0.15s ease,
    transform 100ms ease-out;
}

.xt-showcase-swap:hover {
  background: var(--xt-surface-hover);
  border-color: var(--xt-hairline-strong);
}

.xt-showcase-swap:active {
  transform: scale(0.97);
}

.xt-showcase-tab:focus-visible,
.xt-showcase-playpause:focus-visible,
.xt-showcase-swap:focus-visible {
  outline: 2px solid var(--vp-c-brand-1);
  outline-offset: 2px;
}

@media (max-width: 680px) {
  .xt-showcase-bar {
    padding: 7px 10px;
  }

  .xt-showcase-meta {
    display: none;
  }

  .xt-showcase-tab {
    font-size: 12.5px;
    padding: 0 11px 0 7px;
  }

  .xt-showcase-caption {
    flex-direction: column;
    align-items: flex-start;
    gap: 10px;
  }
}

@media (prefers-reduced-motion: reduce) {
  .xt-showcase-tab,
  .xt-showcase-step,
  .xt-showcase-panel,
  .xt-showcase-playpause,
  .xt-showcase-swap {
    transition: none !important;
  }

  .xt-showcase-tab:active,
  .xt-showcase-playpause:active,
  .xt-showcase-swap:active {
    transform: none !important;
  }

  .xt-showcase-progress {
    display: none;
  }
}
</style>
