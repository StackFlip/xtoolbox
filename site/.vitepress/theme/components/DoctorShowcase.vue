<script setup lang="ts">
interface DoctorRow {
  id: string
  summary: string
}

const checks: readonly DoctorRow[] = [
  { id: 'os_arch', summary: 'linux-x86_64 supported' },
  { id: 'disk_space', summary: '69.8 GB free (~/.local/share)' },
  { id: 'fuse_appimage', summary: '/dev/fuse ready for AppImage' },
  { id: 'usbmuxd', summary: 'ready (/var/run/usbmuxd)' },
  { id: 'aria2c', summary: 'found at /usr/bin/aria2c' },
  { id: 'upstream_xtool_state', summary: 'present (~/.config/xtool)' },
  { id: 'upstream_swiftpm_state', summary: 'present (~/.swiftpm)' },
  { id: 'components', summary: 'xtoolbox, xtool, swift, xdev' },
  { id: 'compat', summary: 'manifest versions compatible' },
  { id: 'container_engine', summary: 'OCI engine ready (podman)' },
  { id: 'xsim_runtime', summary: '0.1.0-preview.1, runtimes=1' },
] as const
</script>

<template>
  <figure class="xt-shot">
    <div class="xt-shot-window">
      <div class="xt-shot-chrome" aria-hidden="true">
        <span class="xt-traffic">
          <i />
          <i />
          <i />
        </span>
        <span class="xt-shot-wintitle">xtoolbox doctor</span>
        <span class="xt-shot-dim-spacer" />
      </div>

      <div
        class="xt-doctor-screen"
        role="img"
        aria-label="Terminal running xtoolbox doctor with all 11 host, component, container engine, and xsim runtime checks passing"
      >
        <div class="xt-doc-top">
          <div class="xt-doc-cmdline">
            <span class="xt-doc-prompt">$</span>
            <span class="xt-doc-cmd">xtoolbox doctor</span>
          </div>
          <div class="xt-doc-subtitle">xtoolbox doctor (linux-x86_64)</div>
        </div>

        <ul class="xt-doc-list">
          <li v-for="item in checks" :key="item.id" class="xt-doc-row">
            <span class="xt-doc-ok">[OK]</span>
            <span class="xt-doc-id">{{ item.id }}</span>
            <span class="xt-doc-summary">{{ item.summary }}</span>
          </li>
        </ul>

        <div class="xt-doc-footer">
          <span class="xt-doc-foot-left"><span class="xt-doc-ok">✓</span> 11/11 checks passed</span>
          <span class="xt-doc-foot-right">exit 0</span>
        </div>
      </div>
    </div>

    <figcaption class="xt-shot-caption">
      <div class="xt-shot-caption-title">Fast host diagnostics</div>
      <p class="xt-shot-caption-guide">
        Verify container engines, FUSE fallback, managed components, and runtime readiness in one
        command.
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

.xt-shot-chrome {
  display: grid;
  grid-template-columns: 56px minmax(0, 1fr) 56px;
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

.xt-shot-dim-spacer {
  width: 56px;
}

.xt-doctor-screen {
  aspect-ratio: 4 / 3;
  background: #0b0c0f;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 10px;
  padding: clamp(14px, 1.7vw, 19px) clamp(14px, 1.9vw, 20px);
  font-family: var(--vp-font-family-mono);
  color: #e8eaee;
  overflow: hidden;
}

.xt-doc-top {
  display: flex;
  flex-direction: column;
  gap: 3px;
  font-size: clamp(11px, 1.1vw, 12.2px);
  line-height: 1.4;
}

.xt-doc-cmdline {
  display: flex;
  align-items: center;
  gap: 7px;
  font-weight: 600;
  color: #ffffff;
}

.xt-doc-prompt {
  color: #ff6256;
  user-select: none;
}

.xt-doc-subtitle {
  color: #8d94a3;
}

.xt-doc-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.xt-doc-row {
  display: grid;
  grid-template-columns: auto minmax(0, 22.5ch) minmax(0, 1fr);
  align-items: baseline;
  gap: 8px;
  font-size: clamp(10.5px, 1.04vw, 11.6px);
  line-height: 1.45;
  white-space: nowrap;
}

.xt-doc-ok {
  color: #6ee7a0;
  font-weight: 600;
}

.xt-doc-id {
  color: #f3f4f6;
  overflow: hidden;
  text-overflow: ellipsis;
}

.xt-doc-summary {
  color: #9ba3b4;
  overflow: hidden;
  text-overflow: ellipsis;
}

.xt-doc-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding-top: 8px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  font-size: clamp(10.5px, 1.04vw, 11.5px);
  line-height: 1.35;
}

.xt-doc-foot-left {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: #e8eaee;
  font-weight: 500;
}

.xt-doc-foot-right {
  color: #8d94a3;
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
    grid-template-columns: 46px minmax(0, 1fr) 46px;
  }

  .xt-shot-dim-spacer {
    width: 46px;
  }
}

@media (max-width: 520px) {
  .xt-doctor-screen {
    aspect-ratio: auto;
    overflow-x: auto;
  }
}
</style>
