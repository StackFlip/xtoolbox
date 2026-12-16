<script setup lang="ts">
import { computed, ref } from 'vue'
import { trackEvent } from '../analytics'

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

const activeSlide = computed(() => slides.find((s) => s.id === activeId.value) ?? slides[0])
const otherSlide = computed(() => slides.find((s) => s.id !== activeId.value) ?? slides[1])

function selectSlide(id: SlideId) {
  if (id === activeId.value) return
  activeId.value = id
  trackEvent('hero_showcase_switched', { slide: id })
}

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
  <figure class="xt-hero-showcase">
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

        <span class="xt-showcase-meta">{{ activeSlide.meta }}</span>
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
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 46px;
  padding: 7px 14px 7px 10px;
  background: var(--xt-surface);
  border-bottom: 1px solid var(--xt-hairline);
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
  .xt-showcase-swap {
    transition: none !important;
  }

  .xt-showcase-tab:active,
  .xt-showcase-swap:active {
    transform: none !important;
  }
}
</style>
