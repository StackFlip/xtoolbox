<script setup lang="ts">
interface HighlightItem {
  title: string
  description: string
  link: string
  icon: 'binary' | 'shield' | 'archive' | 'device' | 'upload' | 'hub'
}

const highlights: HighlightItem[] = [
  {
    icon: 'binary',
    title: 'Single static binary',
    description:
      'Static musl builds on Linux with no FUSE or glibc pinning, plus native Apple Silicon and Intel macOS binaries.',
    link: '/getting-started/installation',
  },
  {
    icon: 'shield',
    title: 'Signed manifests & rollback',
    description:
      'Ed25519-verified releases, atomic swaps, rolling delta upgrades, and instant offline rollback.',
    link: '/reference/security-and-updates',
  },
  {
    icon: 'archive',
    title: 'Apple Artifact Store',
    description:
      'Content-addressed local storage for Xcode and simulator runtimes downloaded directly from Apple or imported offline.',
    link: '/guides/apple-artifact-store',
  },
  {
    icon: 'device',
    title: 'Apple simctl parity',
    description:
      'Runs managed xsim containers on Linux via Podman or Docker and passes straight through to Xcode on macOS.',
    link: '/guides/simulator-and-simctl',
  },
  {
    icon: 'upload',
    title: 'Signing & App Store Connect',
    description:
      'Chunked App Store Connect IPA uploads with API keys or web cookies, plus experimental pure-Rust signing (needs real-world testing).',
    link: '/guides/signing-and-upload',
  },
  {
    icon: 'hub',
    title: 'Unified automation surface',
    description:
      'One 49-command schema powers the CLI, local RPC daemon, stdio MCP server, Browser Hub, and GPUI app.',
    link: '/guides/automation-and-interfaces',
  },
]
</script>

<template>
  <div class="xt-highlights">
    <a
      v-for="item in highlights"
      :key="item.title"
      :href="item.link"
      class="xt-highlight-card"
    >
      <div class="xt-highlight-top">
        <span class="xt-highlight-icon" aria-hidden="true">
          <svg v-if="item.icon === 'binary'" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="4 17 10 11 4 5" />
            <line x1="12" y1="19" x2="20" y2="19" />
          </svg>
          <svg v-else-if="item.icon === 'shield'" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3Z" />
            <path d="M9.5 12l1.8 1.8 3.5-3.8" />
          </svg>
          <svg v-else-if="item.icon === 'archive'" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="4" width="18" height="4" rx="1" />
            <path d="M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8" />
            <path d="M10 12h4" />
          </svg>
          <svg v-else-if="item.icon === 'device'" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="7" y="2.5" width="10" height="19" rx="2.5" />
            <path d="M11 18.5h2" />
          </svg>
          <svg v-else-if="item.icon === 'upload'" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 16V4" />
            <path d="M7.5 8.5L12 4l4.5 4.5" />
            <path d="M4 16v2.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V16" />
          </svg>
          <svg v-else width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="6" cy="12" r="2.5" />
            <circle cx="18" cy="6" r="2.5" />
            <circle cx="18" cy="18" r="2.5" />
            <path d="M8.3 10.9L15.7 7.1M8.3 13.1L15.7 16.9" />
          </svg>
        </span>
        <span class="xt-highlight-arrow" aria-hidden="true">→</span>
      </div>
      <h3 class="xt-highlight-title">{{ item.title }}</h3>
      <p class="xt-highlight-desc">{{ item.description }}</p>
    </a>
  </div>
</template>

<style scoped>
.xt-highlights {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
}

.xt-highlight-card {
  display: flex;
  flex-direction: column;
  gap: 9px;
  padding: 20px 22px 22px;
  border-radius: 16px;
  background: var(--xt-surface);
  border: 1px solid var(--xt-hairline);
  text-decoration: none;
  transition:
    border-color 0.16s ease,
    background-color 0.16s ease,
    transform 120ms ease-out;
}

.xt-highlight-card:hover {
  background: var(--xt-surface-hover);
  border-color: var(--xt-hairline-strong);
  transform: translateY(-2px);
}

.xt-highlight-card:active {
  transform: scale(0.985);
}

.xt-highlight-card:focus-visible {
  outline: 2px solid var(--vp-c-brand-1);
  outline-offset: 2px;
}

.xt-highlight-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 2px;
}

.xt-highlight-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--xt-surface-elevated);
  border: 1px solid var(--xt-hairline);
  color: var(--vp-c-text-1);
}

.xt-highlight-arrow {
  font-size: 14px;
  color: var(--vp-c-text-3);
  transition: transform 140ms ease-out, color 0.14s ease;
}

.xt-highlight-card:hover .xt-highlight-arrow {
  color: var(--vp-c-text-1);
  transform: translateX(2px);
}

.xt-highlight-title {
  margin: 0;
  font-size: 16px;
  font-weight: 650;
  line-height: 1.28;
  letter-spacing: -0.022em;
  color: var(--vp-c-text-1);
}

.xt-highlight-desc {
  margin: 0;
  font-size: 14px;
  line-height: 1.52;
  color: var(--vp-c-text-2);
  text-wrap: pretty;
}

@media (max-width: 860px) {
  .xt-highlights {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 560px) {
  .xt-highlights {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
