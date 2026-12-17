<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { trackEvent } from '../analytics'
import {
  DESKTOP_DOWNLOADS,
  DESKTOP_RELEASE_TAG,
  DESKTOP_RELEASE_VERSION,
  DESKTOP_SUMS_SIG_URL,
  DESKTOP_SUMS_URL,
  type DesktopDownloadItem,
} from '../releases'

const props = withDefaults(
  defineProps<{
    variant?: 'compact' | 'full'
  }>(),
  {
    variant: 'full',
  },
)

const detectedOs = ref<'linux' | 'macos' | null>(null)

onMounted(() => {
  if (typeof navigator === 'undefined') return
  const platform = `${navigator.platform ?? ''} ${navigator.userAgent ?? ''}`.toLowerCase()
  if (platform.includes('mac')) {
    detectedOs.value = 'macos'
  } else if (platform.includes('linux')) {
    detectedOs.value = 'linux'
  }
})

const macDownloads = computed(() => DESKTOP_DOWNLOADS.filter((item) => item.os === 'macos'))
const linuxDownloads = computed(() => DESKTOP_DOWNLOADS.filter((item) => item.os === 'linux'))

function onDownloadClick(item: DesktopDownloadItem) {
  trackEvent('desktop_download_clicked', {
    target: item.id,
    os: item.os,
    format: item.extLabel,
    version: DESKTOP_RELEASE_VERSION,
  })
}
</script>

<template>
  <div
    v-if="props.variant === 'compact'"
    class="xt-dl-compact"
    role="region"
    aria-label="Download xtoolbox-app desktop client"
  >
    <div class="xt-dl-compact-head">
      <div class="xt-dl-compact-title">
        <span class="xt-dl-badge">Desktop App</span>
        <span class="xt-dl-ver">{{ DESKTOP_RELEASE_TAG }}</span>
      </div>
      <div class="xt-dl-compact-meta">
        <a :href="DESKTOP_SUMS_URL" rel="noopener" class="xt-dl-meta-link">SHA256SUMS</a>
        <span aria-hidden="true">·</span>
        <a :href="DESKTOP_SUMS_SIG_URL" rel="noopener" class="xt-dl-meta-link">.minisig</a>
        <span aria-hidden="true">·</span>
        <a href="/getting-started/installation#desktop-app" class="xt-dl-meta-link">
          Tarballs &amp; notes →
        </a>
      </div>
    </div>

    <div class="xt-dl-compact-groups">
      <div class="xt-dl-group" :class="{ preferred: detectedOs === 'linux' }">
        <span class="xt-dl-group-label">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="4" width="18" height="14" rx="2.5" />
            <path d="M8 21h8M12 18v3" />
          </svg>
          <span>Linux</span>
          <span class="xt-dl-ext">.AppImage</span>
        </span>
        <div class="xt-dl-pills">
          <a
            v-for="item in linuxDownloads"
            :key="item.id"
            :href="item.href"
            download
            rel="noopener"
            class="xt-dl-pill"
            :aria-label="`Download xtoolbox-app ${DESKTOP_RELEASE_TAG} for Linux ${item.shortLabel} (${item.extLabel})`"
            @click="onDownloadClick(item)"
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 4v11" />
              <path d="M7.5 10.5 12 15l4.5-4.5" />
              <path d="M4 17v1.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V17" />
            </svg>
            <span>{{ item.shortLabel }}</span>
          </a>
        </div>
      </div>

      <div class="xt-dl-divider" aria-hidden="true" />

      <div class="xt-dl-group" :class="{ preferred: detectedOs === 'macos' }">
        <span class="xt-dl-group-label">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
            <path d="M16.5 12.6c0-2.1 1.7-3.1 1.8-3.2-1-1.4-2.5-1.6-3-1.6-1.3-.1-2.5.8-3.1.8-.6 0-1.6-.8-2.7-.8-1.4 0-2.7.8-3.4 2.1-1.5 2.5-.4 6.2 1 8.2.7 1 1.5 2.1 2.6 2.1 1 0 1.4-.7 2.7-.7 1.2 0 1.6.7 2.7.7 1.1 0 1.8-1 2.5-2 .8-1.2 1.1-2.3 1.1-2.4-.1 0-2.2-.8-2.2-3.2ZM14.5 6.4c.6-.7 1-1.7.9-2.7-.9 0-1.9.6-2.5 1.3-.5.6-1 1.6-.9 2.6 1 .1 1.9-.5 2.5-1.2Z" />
          </svg>
          <span>macOS</span>
          <span class="xt-dl-ext">.dmg</span>
        </span>
        <div class="xt-dl-pills">
          <a
            v-for="item in macDownloads"
            :key="item.id"
            :href="item.href"
            download
            rel="noopener"
            class="xt-dl-pill"
            :aria-label="`Download xtoolbox-app ${DESKTOP_RELEASE_TAG} for macOS ${item.shortLabel} (${item.extLabel})`"
            @click="onDownloadClick(item)"
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 4v11" />
              <path d="M7.5 10.5 12 15l4.5-4.5" />
              <path d="M4 17v1.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V17" />
            </svg>
            <span>{{ item.shortLabel }}</span>
          </a>
        </div>
      </div>
    </div>
  </div>

  <div v-else class="xt-dl-full" role="region" aria-label="xtoolbox-app desktop installers">
    <div class="xt-dl-grid">
      <section class="xt-dl-card" :class="{ preferred: detectedOs === 'linux' }">
        <div class="xt-dl-card-head">
          <div class="xt-dl-card-title-row">
            <span class="xt-dl-card-icon" aria-hidden="true">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="4" width="18" height="14" rx="2.5" />
                <path d="M8 21h8M12 18v3" />
              </svg>
            </span>
            <div>
              <h3 class="xt-dl-card-title">Linux Desktop</h3>
              <span class="xt-dl-card-sub">Portable AppImage · {{ DESKTOP_RELEASE_TAG }}</span>
            </div>
          </div>
          <span class="xt-dl-format-tag">.AppImage</span>
        </div>

        <p class="xt-dl-card-desc">
          Bundles <code>xtoolbox-app</code> and the WebKitGTK Apple sign-in helper. Make executable
          and launch directly (or use <code>--appimage-extract</code> if FUSE is absent).
        </p>

        <div class="xt-dl-card-buttons">
          <a
            v-for="item in linuxDownloads"
            :key="item.id"
            :href="item.href"
            download
            rel="noopener"
            class="xt-dl-btn"
            @click="onDownloadClick(item)"
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 4v11" />
              <path d="M7.5 10.5 12 15l4.5-4.5" />
              <path d="M4 17v1.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V17" />
            </svg>
            <span>{{ item.shortLabel }} .AppImage</span>
          </a>
        </div>

        <div class="xt-dl-card-alt">
          <span>Tarballs:</span>
          <template v-for="(item, idx) in linuxDownloads" :key="`${item.id}-tar`">
            <a :href="item.tarballHref" download rel="noopener" class="xt-dl-meta-link">
              {{ item.tarballFilename }}
            </a>
            <span v-if="idx === 0" aria-hidden="true">·</span>
          </template>
        </div>
      </section>

      <section class="xt-dl-card" :class="{ preferred: detectedOs === 'macos' }">
        <div class="xt-dl-card-head">
          <div class="xt-dl-card-title-row">
            <span class="xt-dl-card-icon" aria-hidden="true">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
                <path d="M16.5 12.6c0-2.1 1.7-3.1 1.8-3.2-1-1.4-2.5-1.6-3-1.6-1.3-.1-2.5.8-3.1.8-.6 0-1.6-.8-2.7-.8-1.4 0-2.7.8-3.4 2.1-1.5 2.5-.4 6.2 1 8.2.7 1 1.5 2.1 2.6 2.1 1 0 1.4-.7 2.7-.7 1.2 0 1.6.7 2.7.7 1.1 0 1.8-1 2.5-2 .8-1.2 1.1-2.3 1.1-2.4-.1 0-2.2-.8-2.2-3.2ZM14.5 6.4c.6-.7 1-1.7.9-2.7-.9 0-1.9.6-2.5 1.3-.5.6-1 1.6-.9 2.6 1 .1 1.9-.5 2.5-1.2Z" />
              </svg>
            </span>
            <div>
              <h3 class="xt-dl-card-title">macOS Desktop</h3>
              <span class="xt-dl-card-sub">Signed checksums · {{ DESKTOP_RELEASE_TAG }}</span>
            </div>
          </div>
          <span class="xt-dl-format-tag">.dmg</span>
        </div>

        <p class="xt-dl-card-desc">
          Compressed disk image containing <code>xtoolbox.app</code> (with <code>WKWebView</code>
          sign-in helper) and an <code>/Applications</code> shortcut.
        </p>

        <div class="xt-dl-card-buttons">
          <a
            v-for="item in macDownloads"
            :key="item.id"
            :href="item.href"
            download
            rel="noopener"
            class="xt-dl-btn"
            @click="onDownloadClick(item)"
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 4v11" />
              <path d="M7.5 10.5 12 15l4.5-4.5" />
              <path d="M4 17v1.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V17" />
            </svg>
            <span>{{ item.shortLabel }} .dmg</span>
          </a>
        </div>

        <div class="xt-dl-card-alt">
          <span>Tarballs:</span>
          <template v-for="(item, idx) in macDownloads" :key="`${item.id}-tar`">
            <a :href="item.tarballHref" download rel="noopener" class="xt-dl-meta-link">
              {{ item.tarballFilename }}
            </a>
            <span v-if="idx === 0" aria-hidden="true">·</span>
          </template>
        </div>
      </section>
    </div>

    <div class="xt-dl-verify-bar">
      <span>
        Verify downloads with
        <a :href="DESKTOP_SUMS_URL" rel="noopener">xtoolbox-app-SHA256SUMS</a>
        and
        <a :href="DESKTOP_SUMS_SIG_URL" rel="noopener">xtoolbox-app-SHA256SUMS.minisig</a>
        (signed with StackFlip's release key).
      </span>
    </div>
  </div>
</template>

<style scoped>
.xt-dl-compact {
  width: 100%;
  max-width: 760px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 11px 14px;
  border-radius: 14px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
  text-align: left;
}

.xt-dl-compact-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.xt-dl-compact-title {
  display: inline-flex;
  align-items: center;
  gap: 7px;
}

.xt-dl-badge {
  font-size: 12px;
  font-weight: 640;
  letter-spacing: -0.01em;
  color: var(--vp-c-text-1);
}

.xt-dl-ver {
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  color: var(--vp-c-text-3);
}

.xt-dl-compact-meta {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--vp-c-text-3);
}

.xt-dl-meta-link {
  color: var(--vp-c-text-2);
  text-decoration: none;
  font-weight: 520;
  transition: color 0.14s ease;
}

.xt-dl-meta-link:hover {
  color: var(--vp-c-brand-1);
  text-decoration: underline;
  text-underline-offset: 3px;
}

.xt-dl-compact-groups {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 14px;
}

.xt-dl-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.xt-dl-group-label {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--vp-c-text-2);
}

.xt-dl-group.preferred .xt-dl-group-label {
  color: var(--vp-c-text-1);
}

.xt-dl-ext {
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  font-weight: 520;
  color: var(--vp-c-text-3);
}

.xt-dl-divider {
  width: 1px;
  height: 22px;
  background: var(--xt-hairline);
}

.xt-dl-pills {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.xt-dl-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 30px;
  padding: 0 11px;
  border-radius: 999px;
  background: var(--xt-surface-elevated);
  border: 1px solid var(--xt-hairline);
  color: var(--vp-c-text-1);
  font-size: 12.5px;
  font-weight: 560;
  text-decoration: none;
  transition:
    background-color 0.14s ease,
    border-color 0.14s ease,
    color 0.14s ease,
    transform 100ms ease-out;
}

.xt-dl-pill:hover {
  background: var(--xt-surface-hover);
  border-color: var(--xt-hairline-strong);
  color: var(--vp-c-brand-1);
}

.xt-dl-group.preferred .xt-dl-pill {
  border-color: var(--xt-hairline-strong);
}

.xt-dl-pill:active,
.xt-dl-btn:active {
  transform: scale(0.97);
}

.xt-dl-pill:focus-visible,
.xt-dl-btn:focus-visible,
.xt-dl-meta-link:focus-visible {
  outline: 2px solid var(--vp-c-brand-1);
  outline-offset: 2px;
}

/* Full variant (Installation page) */
.xt-dl-full {
  margin: 16px 0 20px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.xt-dl-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.xt-dl-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 18px;
  border-radius: 16px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
}

.xt-dl-card.preferred {
  border-color: var(--xt-hairline-strong);
}

.xt-dl-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.xt-dl-card-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.xt-dl-card-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--xt-surface-elevated);
  border: 1px solid var(--xt-hairline);
  color: var(--vp-c-text-1);
  flex-shrink: 0;
}

.xt-dl-card-title {
  margin: 0 !important;
  font-size: 16px !important;
  font-weight: 660 !important;
  line-height: 1.2 !important;
  color: var(--vp-c-text-1) !important;
  border: 0 !important;
  padding: 0 !important;
}

.xt-dl-card-sub {
  display: block;
  margin-top: 2px;
  font-size: 12px;
  color: var(--vp-c-text-3);
}

.xt-dl-format-tag {
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--vp-c-brand-soft);
  color: var(--vp-c-brand-1);
}

.xt-dl-card-desc {
  margin: 0 !important;
  font-size: 13.5px;
  line-height: 1.5;
  color: var(--vp-c-text-2);
}

.xt-dl-card-buttons {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.xt-dl-btn {
  flex: 1 1 140px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 38px;
  padding: 0 14px;
  border-radius: 999px;
  background: var(--vp-c-text-1);
  color: var(--vp-c-bg) !important;
  font-size: 13.5px;
  font-weight: 600;
  text-decoration: none !important;
  transition: opacity 0.14s ease, transform 100ms ease-out;
}

.xt-dl-btn:hover {
  opacity: 0.88;
}

.xt-dl-card-alt {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--vp-c-text-3);
}

.xt-dl-verify-bar {
  padding: 10px 14px;
  border-radius: 12px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
  font-size: 13px;
  line-height: 1.45;
  color: var(--vp-c-text-2);
}

@media (max-width: 720px) {
  .xt-dl-divider {
    display: none;
  }

  .xt-dl-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (prefers-reduced-motion: reduce) {
  .xt-dl-pill,
  .xt-dl-btn,
  .xt-dl-meta-link {
    transition: none !important;
  }

  .xt-dl-pill:active,
  .xt-dl-btn:active {
    transform: none !important;
  }
}
</style>
