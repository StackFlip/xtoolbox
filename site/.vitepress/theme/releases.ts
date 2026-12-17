export const DESKTOP_RELEASE_VERSION = '0.1.0-preview.2'
export const DESKTOP_RELEASE_TAG = `v${DESKTOP_RELEASE_VERSION}`
export const DESKTOP_RELEASE_BASE = `https://xtoolbox.dev/releases/${DESKTOP_RELEASE_VERSION}`
export const DESKTOP_LATEST_BASE = 'https://xtoolbox.dev/releases/latest'

export interface DesktopDownloadItem {
  id: 'macos-aarch64' | 'macos-x86_64' | 'linux-x86_64' | 'linux-aarch64'
  os: 'macos' | 'linux'
  osLabel: string
  archLabel: string
  shortLabel: string
  extLabel: '.dmg' | '.AppImage'
  filename: string
  tarballFilename: string
  href: string
  latestHref: string
  tarballHref: string
}

export const DESKTOP_DOWNLOADS: readonly DesktopDownloadItem[] = [
  {
    id: 'macos-aarch64',
    os: 'macos',
    osLabel: 'macOS',
    archLabel: 'Apple Silicon (arm64)',
    shortLabel: 'Apple Silicon',
    extLabel: '.dmg',
    filename: 'xtoolbox-app-macos-aarch64.dmg',
    tarballFilename: 'xtoolbox-app-macos-aarch64.tar.gz',
    href: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-macos-aarch64.dmg`,
    latestHref: `${DESKTOP_LATEST_BASE}/xtoolbox-app-macos-aarch64.dmg`,
    tarballHref: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-macos-aarch64.tar.gz`,
  },
  {
    id: 'macos-x86_64',
    os: 'macos',
    osLabel: 'macOS',
    archLabel: 'Intel (x86_64)',
    shortLabel: 'Intel',
    extLabel: '.dmg',
    filename: 'xtoolbox-app-macos-x86_64.dmg',
    tarballFilename: 'xtoolbox-app-macos-x86_64.tar.gz',
    href: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-macos-x86_64.dmg`,
    latestHref: `${DESKTOP_LATEST_BASE}/xtoolbox-app-macos-x86_64.dmg`,
    tarballHref: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-macos-x86_64.tar.gz`,
  },
  {
    id: 'linux-x86_64',
    os: 'linux',
    osLabel: 'Linux',
    archLabel: 'x86_64 (AppImage)',
    shortLabel: 'x86_64',
    extLabel: '.AppImage',
    filename: 'xtoolbox-app-linux-x86_64.AppImage',
    tarballFilename: 'xtoolbox-app-linux-x86_64.tar.gz',
    href: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-linux-x86_64.AppImage`,
    latestHref: `${DESKTOP_LATEST_BASE}/xtoolbox-app-linux-x86_64.AppImage`,
    tarballHref: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-linux-x86_64.tar.gz`,
  },
  {
    id: 'linux-aarch64',
    os: 'linux',
    osLabel: 'Linux',
    archLabel: 'ARM64 (AppImage)',
    shortLabel: 'ARM64',
    extLabel: '.AppImage',
    filename: 'xtoolbox-app-linux-aarch64.AppImage',
    tarballFilename: 'xtoolbox-app-linux-aarch64.tar.gz',
    href: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-linux-aarch64.AppImage`,
    latestHref: `${DESKTOP_LATEST_BASE}/xtoolbox-app-linux-aarch64.AppImage`,
    tarballHref: `${DESKTOP_RELEASE_BASE}/xtoolbox-app-linux-aarch64.tar.gz`,
  },
] as const

export const DESKTOP_SUMS_URL = `${DESKTOP_RELEASE_BASE}/xtoolbox-app-SHA256SUMS`
export const DESKTOP_SUMS_SIG_URL = `${DESKTOP_RELEASE_BASE}/xtoolbox-app-SHA256SUMS.minisig`
export const DESKTOP_LATEST_SUMS_URL = `${DESKTOP_LATEST_BASE}/xtoolbox-app-SHA256SUMS`
export const DESKTOP_LATEST_SUMS_SIG_URL = `${DESKTOP_LATEST_BASE}/xtoolbox-app-SHA256SUMS.minisig`
