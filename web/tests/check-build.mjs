import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { JSDOM } from 'jsdom'
import {
  ensureSlideRules,
  slideRulesCss,
} from '../node_modules/@astryxdesign/core/dist/Layer/layerSlideRules.js'

const { document } = new JSDOM(readFileSync('dist/index.html', 'utf8')).window
const link = document.querySelector('link#astryx-layer-slide-rules[rel="stylesheet"]')
assert.ok(link, 'production shell needs the precompiled Astryx Layer sheet')
assert.equal(link.getAttribute('href'), '/assets/astryx-layer.css')
assert.equal(readFileSync('dist/assets/astryx-layer.css', 'utf8'), slideRulesCss())
ensureSlideRules(document)
assert.equal(document.querySelector('style, [style]'), null)
