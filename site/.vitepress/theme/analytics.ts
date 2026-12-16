type PostHogClient = {
  capture: (event: string, properties?: Record<string, unknown>) => void
}

let clientPromise: Promise<PostHogClient | null> | null = null

function isDoNotTrackEnabled(): boolean {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') {
    return true
  }
  const winDnt = (window as Window & { doNotTrack?: string }).doNotTrack
  return navigator.doNotTrack === '1' || winDnt === '1'
}

export function initAnalytics(): Promise<PostHogClient | null> {
  if (clientPromise) {
    return clientPromise
  }
  if (typeof window === 'undefined' || import.meta.env.DEV || isDoNotTrackEnabled()) {
    clientPromise = Promise.resolve(null)
    return clientPromise
  }
  const rawKey = import.meta.env.VITE_POSTHOG_KEY
  const key = typeof rawKey === 'string' ? rawKey.trim() : ''
  if (!key) {
    clientPromise = Promise.resolve(null)
    return clientPromise
  }

  clientPromise = import('posthog-js')
    .then(({ default: posthog }) => {
      posthog.init(key, {
        api_host: 'https://xtoolbox.dev/e',
        ui_host: 'https://eu.posthog.com',
        persistence: 'memory',
        person_profiles: 'identified_only',
        capture_pageview: false,
        capture_pageleave: true,
        capture_exceptions: false,
        autocapture: true,
        respect_dnt: true,
      })
      return posthog
    })
    .catch(() => null)

  return clientPromise
}

export function trackPageview(): void {
  if (typeof window === 'undefined') return
  void initAnalytics().then((client) => {
    client?.capture('$pageview', {
      $current_url: window.location.href,
    })
  })
}

export function trackEvent(event: string, properties?: Record<string, unknown>): void {
  if (typeof window === 'undefined') return
  void initAnalytics().then((client) => {
    client?.capture(event, properties)
  })
}
