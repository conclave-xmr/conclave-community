import type { Plugin } from 'vite'
import {
  SLIDE_RULES_ID,
  slideRulesCss,
} from './node_modules/@astryxdesign/core/dist/Layer/layerSlideRules.js'

// The pinned Layer checks this ID before injecting its @position-try rules.
// Ship exactly its sheet as a local asset so default-src 'self' can load it.
const layers: Plugin = {
  name: 'astryx-layer-css',
  apply: 'build',
  generateBundle() {
    this.emitFile({ type: 'asset', fileName: 'assets/astryx-layer.css', source: slideRulesCss() })
  },
  transformIndexHtml() {
    return [
      { tag: 'link', attrs: { rel: 'stylesheet', id: SLIDE_RULES_ID, href: '/assets/astryx-layer.css' } },
    ]
  },
}

export default {
  build: { assetsInlineLimit: 0 },
  plugins: [layers],
}
