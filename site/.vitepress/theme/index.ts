import DefaultTheme from 'vitepress/theme'
import type { Theme } from 'vitepress'
import Layout from './Layout.vue'
import HomePage from './components/HomePage.vue'
import InstallCommand from './components/InstallCommand.vue'
import DesktopDownloads from './components/DesktopDownloads.vue'
import ProductLineup from './components/ProductLineup.vue'
import HighlightsGrid from './components/HighlightsGrid.vue'
import ScreenshotPlaceholder from './components/ScreenshotPlaceholder.vue'
import { trackPageview } from './analytics'
import './custom.css'

export default {
  extends: DefaultTheme,
  Layout,
  enhanceApp({ app, router }) {
    app.component('HomePage', HomePage)
    app.component('InstallCommand', InstallCommand)
    app.component('DesktopDownloads', DesktopDownloads)
    app.component('ProductLineup', ProductLineup)
    app.component('HighlightsGrid', HighlightsGrid)
    app.component('ScreenshotPlaceholder', ScreenshotPlaceholder)

    if (typeof window !== 'undefined') {
      trackPageview()
      const previousHook = router.onAfterRouteChange
      router.onAfterRouteChange = async (to) => {
        await previousHook?.(to)
        trackPageview()
      }
    }
  },
} satisfies Theme
