<script setup lang="ts">
import { computed } from 'vue'
import { useData } from 'vitepress'

interface Props {
  /** Base filename without extension under site/screenshots/ */
  slug: string
  /** Visitor-facing caption title shown both while pending and once captured */
  captionTitle: string
  /** Visitor-facing caption description shown once the real screenshot exists */
  caption: string
  /** Alt text for the rendered screenshot */
  alt: string
  /** Window bar title */
  windowTitle: string
  /** Aspect ratio matching the requested capture ("16/9", "16/10", or "4/3") */
  aspect?: '16/9' | '16/10' | '4/3'
  /** Intrinsic width & height matching the @2x capture to prevent CLS */
  intrinsicWidth?: number
  intrinsicHeight?: number
  /** Owner capture spec shown only while the screenshot asset is absent */
  captureSpec: string
  captureGuide: string
  accent?: 'coral' | 'sky' | 'violet' | 'pear'
  variant?: 'hero' | 'pearcode' | 'hub' | 'doctor'
  /** Load hero screenshots eagerly */
  eager?: boolean
  /** Omit decorative window chrome if the captured screenshot already includes native framing */
  frameless?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  aspect: '16/10',
  intrinsicWidth: 1600,
  intrinsicHeight: 1000,
  accent: 'coral',
  variant: 'hero',
  eager: false,
  frameless: false,
})

const { isDark } = useData()

// Auto-discover dropped-in screenshots at build time.
// Supports .avif, .webp, .png and optional -light / -dark theme variants.
const discovered = import.meta.glob('../../../screenshots/*.{avif,webp,png}', {
  eager: true,
  import: 'default',
}) as Record<string, string>

function findAsset(baseName: string): string | undefined {
  for (const ext of ['avif', 'webp', 'png']) {
    const key = `../../../screenshots/${baseName}.${ext}`
    if (discovered[key]) {
      return discovered[key]
    }
  }
  return undefined
}

const resolvedSrc = computed(() => {
  const themed = isDark.value
    ? findAsset(`${props.slug}-dark`)
    : findAsset(`${props.slug}-light`)
  return themed ?? findAsset(props.slug) ?? ''
})

const hasScreenshot = computed(() => Boolean(resolvedSrc.value))
const showOwnerGuide = computed(() => !hasScreenshot.value && import.meta.env.DEV)
const dropPath = computed(() => `site/screenshots/${props.slug}.png`)
const shortDropPath = computed(() => `site/screenshots/${props.slug}.png`)
</script>

<template>
  <figure class="xt-shot" :class="[`accent-${accent}`, `variant-${variant}`]">
    <div class="xt-shot-window" :class="{ frameless }">
      <div v-if="!frameless" class="xt-shot-chrome" aria-hidden="true">
        <span class="xt-traffic">
          <i />
          <i />
          <i />
        </span>
        <span class="xt-shot-wintitle">{{ windowTitle }}</span>
        <span v-if="showOwnerGuide" class="xt-shot-dim">{{ captureSpec }}</span>
        <span v-else class="xt-shot-dim-spacer" />
      </div>

      <img
        v-if="hasScreenshot"
        :src="resolvedSrc"
        :alt="alt"
        :width="intrinsicWidth"
        :height="intrinsicHeight"
        :loading="eager ? 'eager' : 'lazy'"
        :fetchpriority="eager ? 'high' : 'auto'"
        class="xt-shot-img"
        :style="{ aspectRatio: `${intrinsicWidth} / ${intrinsicHeight}` }"
      />

      <div v-else class="xt-shot-stage" :style="{ aspectRatio: aspect }">
        <div class="xt-shot-glow" aria-hidden="true" />

        <!-- Neutral illustrative composition hints matching the target screenshot layout -->
        <div v-if="variant === 'hero'" class="xt-mock-hero" aria-hidden="true">
          <div class="xt-mock-terminal">
            <div class="xt-mock-line accent-line">$ uname -sm</div>
            <div class="xt-mock-line muted">Linux x86_64</div>
            <div class="xt-mock-line accent-line">$ xtoolbox run --app ./build/MyApp.app</div>
            <div class="xt-mock-line muted">Target: iPhone · iOS Simulator (Podman)</div>
            <div class="xt-mock-line ok">✓ Booted simulator &amp; launched MyApp</div>
          </div>
          <div class="xt-mock-phone">
            <div class="xt-mock-notch" />
            <div class="xt-mock-screen">
              <img src="/icons/xsim.svg" alt="" width="44" height="44" class="xt-mock-badge-icon" />
              <span class="xt-mock-screen-label">xsim · iOS</span>
            </div>
            <div class="xt-mock-homebar" />
          </div>
        </div>

        <div v-else-if="variant === 'pearcode'" class="xt-mock-pear-wide" aria-hidden="true">
          <div class="xt-mock-chat">
            <div class="xt-mock-bubble user">
              Boot the iOS Simulator on Linux and verify the settings screen in dark mode.
            </div>
            <div class="xt-mock-bubble agent">
              Launched via xsim · inspecting live frame in the Device Panel…
            </div>
          </div>
          <div class="xt-mock-phone">
            <div class="xt-mock-notch" />
            <div class="xt-mock-screen">
              <img src="/icons/pearcode.svg" alt="" width="44" height="44" class="xt-mock-badge-icon" />
              <span class="xt-mock-screen-label">Device Panel</span>
            </div>
            <div class="xt-mock-homebar" />
          </div>
        </div>

        <div v-else-if="variant === 'hub'" class="xt-mock-hub" aria-hidden="true">
          <div class="xt-mock-hub-tabs">
            <span>Tools</span>
            <span>Onboarding</span>
            <span class="active">Simulators</span>
            <span>RPC / MCP</span>
          </div>
          <div class="xt-mock-hub-grid">
            <div class="xt-mock-tile"><strong>Simulators &amp; Pool</strong><span>Live runtimes &amp; device controls</span></div>
            <div class="xt-mock-tile"><strong>127.0.0.1:7878</strong><span>Self-contained · zero external assets</span></div>
          </div>
        </div>

        <div v-else class="xt-mock-doctor" aria-hidden="true">
          <div class="xt-mock-terminal compact">
            <div class="xt-mock-line accent-line">$ xtoolbox doctor</div>
            <div class="xt-mock-line ok">[OK] os_arch · container_engine</div>
            <div class="xt-mock-line ok">[OK] components · xsim_runtime</div>
            <div class="xt-mock-line muted">All host readiness checks passed</div>
          </div>
        </div>

        <div v-if="showOwnerGuide" class="xt-shot-overlay-pill" :title="dropPath">
          <span class="xt-shot-pill-label">Drop screenshot</span>
          <code>{{ shortDropPath }}</code>
        </div>
      </div>
    </div>

    <figcaption class="xt-shot-caption">
      <div class="xt-shot-caption-title">{{ captionTitle }}</div>
      <p class="xt-shot-caption-guide">
        {{ showOwnerGuide ? captureGuide : caption }}
      </p>
    </figcaption>
  </figure>
</template>

<style scoped>
.xt-shot {
  margin: 0;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
  text-align: left;
}

.xt-shot-window {
  min-width: 0;
  border-radius: 18px;
  overflow: hidden;
  background: var(--xt-surface-elevated);
  border: 1px solid var(--xt-hairline);
  box-shadow: var(--xt-shadow-window);
}

.xt-shot-window.frameless {
  border-radius: 14px;
}

.xt-shot-chrome {
  display: grid;
  grid-template-columns: 56px minmax(0, 1fr) auto;
  align-items: center;
  gap: 10px;
  height: 36px;
  padding: 0 14px;
  background: var(--xt-surface);
  border-bottom: 1px solid var(--xt-hairline);
  font-size: 12px;
  letter-spacing: 0;
  color: var(--vp-c-text-3);
}

.xt-traffic {
  display: inline-flex;
  gap: 6px;
}

.xt-traffic i {
  display: block;
  width: 10px;
  height: 10px;
  border-radius: 999px;
  background: var(--xt-hairline-strong);
}

.xt-shot-wintitle {
  text-align: center;
  font-weight: 550;
  color: var(--vp-c-text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.xt-shot-dim {
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  color: var(--vp-c-text-3);
  white-space: nowrap;
}

.xt-shot-dim-spacer {
  width: 56px;
}

.xt-shot-img {
  display: block;
  width: 100%;
  height: auto;
  object-fit: cover;
}

.xt-shot-stage {
  position: relative;
  width: 100%;
  min-width: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 18px;
  padding: clamp(20px, 3vw, 36px) clamp(16px, 3vw, 32px) 18px;
  background:
    radial-gradient(circle at 1px 1px, var(--xt-hairline) 1px, transparent 0) 0 0 / 22px 22px,
    var(--vp-c-bg);
  overflow: hidden;
}

.xt-shot-glow {
  position: absolute;
  width: 440px;
  height: 240px;
  border-radius: 999px;
  filter: blur(64px);
  opacity: 0.14;
  pointer-events: none;
}

.accent-coral .xt-shot-glow {
  background: #ff5145;
}
.accent-sky .xt-shot-glow {
  background: #36b9ff;
}
.accent-violet .xt-shot-glow {
  background: #9958e1;
}
.accent-pear .xt-shot-glow {
  background: #3fae62;
}

/* Hero & wide PearCode compositions */
.xt-mock-hero,
.xt-mock-pear-wide {
  position: relative;
  z-index: 1;
  width: 100%;
  max-width: 820px;
  min-width: 0;
  display: grid;
  grid-template-columns: minmax(0, 1fr) 182px;
  align-items: center;
  gap: clamp(16px, 2.8vw, 30px);
}

.xt-mock-terminal {
  min-width: 0;
  width: 100%;
  padding: 20px 22px;
  border-radius: 14px;
  background: var(--xt-code-bg);
  border: 1px solid var(--xt-code-border);
  font-family: var(--vp-font-family-mono);
  font-size: 13px;
  line-height: 1.76;
  letter-spacing: 0;
  color: var(--xt-code-text);
  box-shadow: var(--xt-shadow-sm);
  overflow: hidden;
}

.xt-mock-terminal.compact {
  padding: 14px 16px;
  font-size: 12px;
  line-height: 1.65;
}

.xt-mock-line {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.xt-mock-line.accent-line {
  color: #ffffff;
  font-weight: 500;
}

.xt-mock-line.muted {
  color: rgba(245, 246, 248, 0.58);
}

.xt-mock-line.ok {
  color: #8ee6a8;
}

.xt-mock-phone {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: space-between;
  height: 294px;
  width: 182px;
  padding: 13px 12px 11px;
  border-radius: 32px;
  background: #14161c;
  border: 2px solid rgba(255, 255, 255, 0.14);
  box-shadow: 0 20px 44px -18px rgba(0, 0, 0, 0.65);
  justify-self: center;
}

.xt-mock-notch {
  width: 44px;
  height: 9px;
  border-radius: 999px;
  background: #08090c;
}

.xt-mock-screen {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}

.xt-mock-badge-icon {
  border-radius: 22.46%;
  box-shadow: 0 8px 18px -8px rgba(0, 0, 0, 0.6);
}

.xt-mock-screen-label {
  font-size: 11.5px;
  font-weight: 600;
  color: rgba(246, 246, 248, 0.86);
  letter-spacing: 0;
}

.xt-mock-homebar {
  width: 48px;
  height: 4px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.34);
}

/* Browser Hub & Doctor silhouettes */
.xt-mock-hub,
.xt-mock-doctor {
  position: relative;
  z-index: 1;
  width: 100%;
  max-width: 400px;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.xt-mock-hub-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.xt-mock-hub-tabs span {
  font-size: 11.5px;
  font-weight: 560;
  letter-spacing: 0;
  padding: 5px 10px;
  border-radius: 999px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
  color: var(--vp-c-text-2);
}

.xt-mock-hub-tabs span.active {
  background: var(--vp-c-text-1);
  color: var(--vp-c-bg);
  border-color: transparent;
}

.xt-mock-hub-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.xt-mock-tile {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 14px;
  border-radius: 12px;
  background: var(--xt-surface-elevated);
  border: 1px solid var(--xt-hairline);
}

.xt-mock-tile strong {
  font-size: 13px;
  font-weight: 650;
  color: var(--vp-c-text-1);
  letter-spacing: -0.015em;
}

.xt-mock-tile span {
  font-size: 11.5px;
  line-height: 1.4;
  color: var(--vp-c-text-3);
  letter-spacing: 0;
}

/* PearCode chat bubbles */
.xt-mock-chat {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.xt-mock-bubble {
  padding: 12px 14px;
  border-radius: 14px;
  font-size: 13px;
  line-height: 1.48;
  border: 1px solid var(--xt-hairline);
}

.xt-mock-bubble.user {
  background: var(--xt-surface);
  color: var(--vp-c-text-1);
}

.xt-mock-bubble.agent {
  background: var(--xt-surface-elevated);
  color: var(--vp-c-text-2);
}

/* Developer placeholder drop indicator */
.xt-shot-overlay-pill {
  position: relative;
  z-index: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  max-width: 100%;
  padding: 5px 11px;
  border-radius: 10px;
  background: var(--xt-surface);
  border: 1px dashed var(--xt-hairline-strong);
  font-size: 11px;
  letter-spacing: 0;
  color: var(--vp-c-text-2);
}

.xt-shot-pill-label {
  flex-shrink: 0;
  font-weight: 600;
  color: var(--vp-c-text-3);
}

.xt-shot-overlay-pill code {
  font-family: var(--vp-font-family-mono);
  font-size: 10.5px;
  color: var(--vp-c-text-1);
  background: transparent;
  padding: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.xt-shot-caption {
  padding-inline: 2px;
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

@media (max-width: 680px) {
  .xt-shot-chrome {
    grid-template-columns: 46px minmax(0, 1fr);
  }

  .xt-shot-dim,
  .xt-shot-dim-spacer {
    display: none;
  }

  .xt-shot-stage {
    aspect-ratio: auto !important;
    min-height: 240px;
  }

  .xt-mock-hero,
  .xt-mock-pear-wide {
    grid-template-columns: minmax(0, 1fr);
    justify-items: center;
  }

  .xt-mock-line {
    white-space: normal;
    word-break: break-word;
  }

  .xt-mock-phone {
    height: 184px;
    width: 118px;
    border-radius: 22px;
  }

  .xt-mock-hub-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
