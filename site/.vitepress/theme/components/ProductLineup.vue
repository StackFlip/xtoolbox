<script setup lang="ts">
interface ProductItem {
  id: string
  name: string
  icon: string
  description: string
  githubUrl: string
  docsLink: string
  docsLabel: string
}

// Repository links for the StackFlip product lineup.
// Update sibling slugs here if any repository uses a different public name.
const products: ProductItem[] = [
  {
    id: 'xtoolbox',
    name: 'xtoolbox',
    icon: '/icons/xtoolbox.svg',
    description:
      'The unified cross-platform toolchain for iOS development. On Linux, it manages Swift, SDKs, simulator runtimes, xdev, and xsim. On macOS, it uses the tools built into Xcode.',
    githubUrl: 'https://github.com/StackFlip/xtoolbox',
    docsLink: '/getting-started/quickstart',
    docsLabel: 'Quickstart',
  },
  {
    id: 'xdev',
    name: 'xdev',
    icon: '/icons/xdev.svg',
    description:
      'Build, test, debug, and run iOS apps from the command line on Linux and macOS across simulators, iPhones, and iPads.',
    githubUrl: 'https://github.com/StackFlip/xdev',
    docsLink: '/guides/toolchains-and-components#xdev',
    docsLabel: 'Documentation',
  },
  {
    id: 'xsim',
    name: 'xsim',
    icon: '/icons/xsim.svg',
    description:
      'Run the iOS Simulator on Linux in a desktop window for interactive development or headlessly for automated tests.',
    githubUrl: 'https://github.com/StackFlip/xsim',
    docsLink: '/guides/simulator-and-simctl',
    docsLabel: 'Documentation',
  },
  {
    id: 'pear-code',
    name: 'PearCode',
    icon: '/icons/pearcode.svg',
    description:
      'Let coding agents control the iOS Simulator on Linux in the Device Panel with this unofficial fork of T3 Code.',
    githubUrl: 'https://github.com/StackFlip/pearcode',
    docsLink: '/guides/automation-and-interfaces#pearcode',
    docsLabel: 'Documentation',
  },
]
</script>

<template>
  <div class="xt-lineup">
    <article
      v-for="item in products"
      :key="item.id"
      class="xt-product"
      :aria-labelledby="`product-${item.id}`"
    >
      <a
        :href="item.docsLink"
        tabindex="-1"
        aria-hidden="true"
        class="xt-product-icon-link"
      >
        <img
          :src="item.icon"
          alt=""
          class="xt-product-icon"
          width="112"
          height="112"
          loading="lazy"
        />
      </a>

      <div class="xt-product-body">
        <h3 :id="`product-${item.id}`" class="xt-product-name">
          {{ item.name }}
        </h3>

        <p class="xt-product-desc" :class="{ balance: item.id === 'xtoolbox' }">
          {{ item.description }}
        </p>

        <div class="xt-product-links">
          <a
            :href="item.githubUrl"
            target="_blank"
            rel="noopener noreferrer"
            class="xt-product-action xt-product-github"
            :aria-label="`${item.name} on GitHub`"
          >
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="currentColor"
              aria-hidden="true"
            >
              <path
                d="M12 .5C5.65.5.5 5.65.5 12c0 5.09 3.29 9.4 7.86 10.92.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.08 11.08 0 0 1 5.78 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.8 1.19 1.83 1.19 3.09 0 4.42-2.7 5.39-5.26 5.68.41.36.78 1.06.78 2.14 0 1.54-.01 2.79-.01 3.17 0 .31.21.67.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"
              />
            </svg>
            <span>GitHub</span>
            <span class="xt-arrow" aria-hidden="true">↗</span>
          </a>

          <a
            :href="item.docsLink"
            class="xt-product-action xt-product-docs"
            :aria-label="`${item.name} ${item.docsLabel.toLowerCase()}`"
          >
            <span>{{ item.docsLabel }}</span>
            <span aria-hidden="true">→</span>
          </a>
        </div>
      </div>
    </article>
  </div>
</template>

<style scoped>
.xt-lineup {
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 676px;
}

.xt-product {
  display: grid;
  grid-template-columns: clamp(78px, 14vw, 108px) minmax(0, 1fr);
  align-items: center;
  gap: clamp(18px, 4vw, 30px);
  padding-block: clamp(22px, 3.6vw, 28px);
}

.xt-product:first-child {
  padding-top: 4px;
}

.xt-product + .xt-product {
  border-top: 1px solid var(--xt-hairline);
}

.xt-product-icon-link {
  display: block;
  border-radius: 22.46%;
  transition: transform 140ms ease-out;
}

.xt-product-icon-link:hover {
  transform: translateY(-1px) scale(1.015);
}

.xt-product-icon-link:active {
  transform: scale(0.97);
}

.xt-product-icon {
  display: block;
  width: 100%;
  height: auto;
  border-radius: 22.46%;
  box-shadow: var(--xt-icon-shadow);
}

.xt-product-body {
  min-width: 0;
}

.xt-product-name {
  margin: 0 !important;
  font-size: clamp(22px, 3.4vw, 27px) !important;
  font-weight: 670 !important;
  line-height: 1.15 !important;
  letter-spacing: -0.04em !important;
  color: var(--vp-c-text-1) !important;
}

.xt-product-desc {
  margin: 7px 0 0 !important;
  max-width: 50ch;
  font-size: clamp(15px, 2vw, 16.5px);
  line-height: 1.5;
  color: var(--vp-c-text-2);
  text-wrap: pretty;
}

.xt-product-desc.balance {
  text-wrap: balance;
}

.xt-product-links {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  margin-top: 10px;
}

.xt-product-action {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-height: 30px;
  font-size: 13.5px;
  font-weight: 560 !important;
  letter-spacing: 0;
  text-decoration: none !important;
  border-radius: 6px;
  transition: color 0.14s ease, opacity 0.14s ease, transform 100ms ease-out;
}

.xt-product-action:active {
  transform: scale(0.97);
}

.xt-product-action:focus-visible {
  outline: 2px solid var(--vp-c-brand-1);
  outline-offset: 3px;
}

.xt-product-github {
  color: var(--vp-c-text-1) !important;
}

.xt-product-github:hover {
  color: var(--vp-c-brand-1) !important;
}

.xt-arrow {
  font-size: 11px;
  opacity: 0.65;
}

.xt-product-docs {
  color: var(--vp-c-brand-1) !important;
}

.xt-product-docs:hover {
  text-decoration: underline !important;
  text-underline-offset: 3px;
}

@media (max-width: 520px) {
  .xt-product {
    grid-template-columns: clamp(58px, 18vw, 76px) minmax(0, 1fr);
    align-items: start;
    gap: 16px;
  }

  .xt-product-icon-link {
    margin-top: 2px;
  }
}
</style>
