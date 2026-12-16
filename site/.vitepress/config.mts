import { defineConfig } from 'vitepress'

const SITE_URL = 'https://xtoolbox.dev'
const SITE_TITLE = 'xtoolbox'
const SITE_DESCRIPTION =
  'The unified cross-platform toolchain for iOS development. Manage Swift, xtool, Apple Artifacts, xsim, xdev, signing, and App Store Connect uploads from one static binary.'

export default defineConfig({
  lang: 'en-US',
  title: SITE_TITLE,
  titleTemplate: ':title | xtoolbox.dev',
  description: SITE_DESCRIPTION,
  cleanUrls: true,
  lastUpdated: false,
  srcExclude: ['**/_*.md', 'screenshots/**'],

  sitemap: {
    hostname: SITE_URL,
  },

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/favicon.svg' }],
    ['meta', { name: 'theme-color', content: '#101114', media: '(prefers-color-scheme: dark)' }],
    ['meta', { name: 'theme-color', content: '#ffffff', media: '(prefers-color-scheme: light)' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'xtoolbox.dev' }],
    ['meta', { property: 'og:title', content: 'xtoolbox: Build and run iOS apps on Linux & macOS' }],
    ['meta', { property: 'og:description', content: SITE_DESCRIPTION }],
    ['meta', { property: 'og:image', content: `${SITE_URL}/og-image.png` }],
    ['meta', { property: 'og:image:width', content: '1200' }],
    ['meta', { property: 'og:image:height', content: '630' }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:title', content: 'xtoolbox: Build and run iOS apps on Linux & macOS' }],
    ['meta', { name: 'twitter:description', content: SITE_DESCRIPTION }],
    ['meta', { name: 'twitter:image', content: `${SITE_URL}/og-image.png` }],
  ],

  transformPageData(pageData) {
    const canonicalPath = pageData.relativePath
      .replace(/index\.md$/, '')
      .replace(/\.md$/, '')
    const canonicalUrl = canonicalPath ? `${SITE_URL}/${canonicalPath}` : `${SITE_URL}/`

    pageData.frontmatter.head ??= []
    pageData.frontmatter.head.push(
      ['link', { rel: 'canonical', href: canonicalUrl }],
      ['meta', { property: 'og:url', content: canonicalUrl }],
    )
  },

  themeConfig: {
    logo: {
      src: '/icons/xtoolbox.svg',
      alt: 'xtoolbox Toolcat mark',
    },
    siteTitle: 'xtoolbox',

    search: {
      provider: 'local',
      options: {
        detailedView: true,
      },
    },

    nav: [
      { text: 'Introduction', link: '/getting-started/introduction', activeMatch: '^/getting-started/introduction$' },
      { text: 'Get Started', link: '/getting-started/installation', activeMatch: '^/getting-started/(?!introduction)' },
      { text: 'Guides', link: '/guides/toolchains-and-components', activeMatch: '^/guides/' },
      { text: 'Reference', link: '/reference/cli-commands', activeMatch: '^/reference/' },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/StackFlip/xtoolbox' },
      { icon: 'discord', link: 'https://discord.gg/DMDtXZbm6T' },
    ],

    sidebar: [
      {
        text: 'Getting Started',
        collapsed: false,
        items: [
          { text: 'Introduction', link: '/getting-started/introduction' },
          { text: 'Installation', link: '/getting-started/installation' },
          { text: 'Quickstart', link: '/getting-started/quickstart' },
          { text: 'Shell & Completions', link: '/getting-started/shell-and-completions' },
          { text: 'Directory Layout', link: '/getting-started/directory-layout' },
        ],
      },
      {
        text: 'Guides',
        collapsed: false,
        items: [
          { text: 'Toolchains & Components', link: '/guides/toolchains-and-components' },
          { text: 'Apple Artifact Store', link: '/guides/apple-artifact-store' },
          { text: 'iOS Simulator & simctl', link: '/guides/simulator-and-simctl' },
          { text: 'Signing & App Store Connect', link: '/guides/signing-and-upload' },
          { text: 'Debugging, Devices & Distros', link: '/guides/debugging-devices-and-distros' },
          { text: 'Automation & Interfaces', link: '/guides/automation-and-interfaces' },
          { text: 'CI & GitHub Actions', link: '/guides/github-actions' },
        ],
      },
      {
        text: 'Reference',
        collapsed: false,
        items: [
          { text: 'CLI & Schema Reference', link: '/reference/cli-commands' },
          { text: 'Configuration & Environment', link: '/reference/configuration-and-env' },
          { text: 'Security, Verification & Updates', link: '/reference/security-and-updates' },
          { text: 'Cloudflare Pages Deployment', link: '/reference/cloudflare-pages' },
        ],
      },
    ],

    outline: {
      level: [2, 3],
      label: 'On this page',
    },

    footer: {
      message: 'Built by StackFlip · Zero redistribution of Apple files · <a href="https://discord.gg/DMDtXZbm6T" target="_blank" rel="noopener noreferrer">Discord</a>',
      copyright: 'xtoolbox.dev · MIT License',
    },

    docFooter: {
      prev: 'Previous',
      next: 'Next',
    },
  },
})
