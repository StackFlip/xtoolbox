<script setup lang="ts">
import InstallCommand from './InstallCommand.vue'
import ProductLineup from './ProductLineup.vue'
import HighlightsGrid from './HighlightsGrid.vue'
import ScreenshotPlaceholder from './ScreenshotPlaceholder.vue'
</script>

<template>
  <div class="xt-home">
    <section class="xt-hero" aria-labelledby="hero-title">
      <div class="xt-hero-mark-wrap">
        <img
          src="/icons/xtoolbox.svg"
          alt="xtoolbox Toolcat mark"
          class="xt-hero-logo"
          width="76"
          height="76"
        />
      </div>

      <a
        href="https://discord.gg/DMDtXZbm6T"
        target="_blank"
        rel="noopener noreferrer"
        class="xt-preview-pill"
      >
        <span class="xt-preview-dot" aria-hidden="true" />
        <span class="xt-preview-label">Developer Preview</span>
        <span class="xt-preview-sep" aria-hidden="true">·</span>
        <span class="xt-preview-sub">Join Discord <span aria-hidden="true">→</span></span>
      </a>

      <h1 id="hero-title" class="xt-hero-title">
        Build and run iOS apps on Linux.
      </h1>

      <p class="xt-hero-tagline">
        One static Rust binary that sets up Swift, SDKs, simulator runtimes, signing, and App Store
        Connect uploads, with native Xcode passthrough on macOS.
      </p>

      <InstallCommand />

      <div class="xt-hero-actions">
        <a href="/getting-started/installation" class="xt-btn xt-btn-primary">
          Get Started <span aria-hidden="true">→</span>
        </a>
        <a href="/getting-started/introduction" class="xt-btn xt-btn-secondary">
          Introduction
        </a>
      </div>

      <div class="xt-hero-stage">
        <ScreenshotPlaceholder
          slug="hero-linux-sim"
          variant="hero"
          accent="coral"
          aspect="16/9"
          :intrinsic-width="2400"
          :intrinsic-height="1350"
          :eager="true"
          window-title="xtoolbox run · xsim iOS Simulator on Linux"
          capture-spec="1200×675 @2x"
          alt="Linux terminal running xtoolbox run alongside a live xsim iOS Simulator window"
          caption-title="iOS Simulator on Linux"
          caption="Boot, install, and launch iOS apps directly from your Linux terminal with Apple simctl parity."
          capture-guide="Recommended capture (1200×675 logical @2x → 2400×1350 PNG, dark canvas, no OS chrome): Terminal on the left (~60%) showing uname -sm → Linux x86_64 and xtoolbox run --app ./build/MyApp.app, beside a live xsim window displaying a rich SwiftUI app. See site/screenshots/README.md."
        />
      </div>
    </section>

    <section class="xt-section" aria-labelledby="lineup-heading">
      <div class="xt-intro-split">
        <div class="xt-section-header xt-intro-sticky">
          <span class="xt-section-kicker">Introduction</span>
          <h2 id="lineup-heading" class="xt-section-heading">
            Four tools for iOS development.
          </h2>
          <p class="xt-section-sub">
            Manage Swift, xtool, xdev, and xsim through xtoolbox’s signed manifests, and bring
            coding agents into the simulator with PearCode.
          </p>
        </div>
        <ProductLineup />
      </div>
    </section>

    <section class="xt-section" aria-labelledby="highlights-heading">
      <div class="xt-section-header">
        <span class="xt-section-kicker">Architecture</span>
        <h2 id="highlights-heading" class="xt-section-heading">
          Engineered for zero runtime friction.
        </h2>
        <p class="xt-section-sub">
          Everything stays isolated, cryptographically verified, and reversible offline.
        </p>
      </div>
      <HighlightsGrid />
    </section>

    <section class="xt-section" aria-labelledby="interfaces-heading">
      <div class="xt-section-header">
        <span class="xt-section-kicker">Interfaces</span>
        <h2 id="interfaces-heading" class="xt-section-heading">
          CLI first, visual and agent-ready.
        </h2>
        <p class="xt-section-sub">
          Drive the simulator from PearCode, inspect devices in the loopback Browser Hub, or run
          host diagnostics from your terminal.
        </p>
      </div>

      <div class="xt-interfaces-stack">
        <ScreenshotPlaceholder
          slug="pearcode-device-panel"
          variant="pearcode"
          accent="pear"
          aspect="16/9"
          :intrinsic-width="2400"
          :intrinsic-height="1350"
          window-title="PearCode · Device Panel (Linux xsim)"
          capture-spec="1200×675 @2x"
          alt="PearCode on Linux showing a coding agent thread alongside a live iOS Simulator in the Device Panel"
          caption-title="Agent-driven simulator control in PearCode"
          caption="Watch coding agents launch builds, inspect UI state, and drive the Linux iOS Simulator live inside the Device Panel."
          capture-guide="Recommended capture (1200×675 logical @2x → 2400×1350 PNG, frameless viewport): Split view with a short agent turn on the left and the same sample SwiftUI app streaming live inside PearCode’s Device Panel on the right. See site/screenshots/README.md."
        />

        <div class="xt-showcase-grid">
          <ScreenshotPlaceholder
            slug="browser-hub"
            variant="hub"
            accent="sky"
            aspect="16/10"
            :intrinsic-width="1600"
            :intrinsic-height="1000"
            window-title="http://127.0.0.1:7878 · xtoolbox hub"
            capture-spec="800×500 @2x"
            alt="Loopback Browser Hub showing prepared iOS runtimes and booted simulator controls"
            caption-title="Loopback Browser Hub"
            caption="Manage components, inspect simulators, and invoke RPC or Streamable HTTP MCP tools locally with zero external assets."
            capture-guide="Recommended capture (800×500 logical @2x → 1600×1000 PNG, dark mode, viewport only): Open http://127.0.0.1:7878 on the Simulators & Pool tab with prepared runtimes and one booted device. See site/screenshots/README.md."
          />

          <ScreenshotPlaceholder
            slug="doctor-check"
            variant="doctor"
            accent="violet"
            aspect="16/10"
            :intrinsic-width="1600"
            :intrinsic-height="1000"
            window-title="xtoolbox doctor"
            capture-spec="800×500 @2x"
            alt="Terminal running xtoolbox doctor with passing host, component, and simulator checks"
            caption-title="Fast host diagnostics"
            caption="Verify container engines, FUSE fallback, managed components, and runtime readiness in one command."
            capture-guide="Recommended capture (800×500 logical @2x → 1600×1000 PNG, dark terminal): Clean all-green xtoolbox doctor output with no personal home paths or usernames visible. See site/screenshots/README.md."
          />
        </div>
      </div>
    </section>

    <section class="xt-section" aria-labelledby="cta-heading">
      <div class="xt-cta-panel">
        <h2 id="cta-heading">Ready to set up your machine?</h2>
        <p>
          Install xtoolbox, run <code class="xt-inline-cmd">xtoolbox setup</code>, and check host
          readiness in under two seconds with <code class="xt-inline-cmd">xtoolbox doctor</code>.
        </p>
        <div class="xt-hero-actions">
          <a href="/getting-started/installation" class="xt-btn xt-btn-primary">
            Install xtoolbox <span aria-hidden="true">→</span>
          </a>
          <a href="/getting-started/quickstart" class="xt-btn xt-btn-secondary">
            Quickstart Guide
          </a>
          <a
            href="https://discord.gg/DMDtXZbm6T"
            target="_blank"
            rel="noopener noreferrer"
            class="xt-btn xt-btn-secondary"
          >
            Join Discord
          </a>
        </div>
      </div>
    </section>
  </div>
</template>
