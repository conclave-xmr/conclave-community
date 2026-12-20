import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const read = path => readFileSync(path, 'utf8')

test('build_contract pins Astryx and excludes unsupported dependencies', () => {
  const pkg = JSON.parse(read('package.json'))
  const deps = { ...pkg.dependencies, ...pkg.devDependencies }
  for (const name of ['@astryxdesign/core', '@astryxdesign/theme-neutral', '@astryxdesign/cli', '@stylexjs/stylex']) {
    assert.match(deps[name], /^\d+\.\d+\.\d+$/)
  }
  for (const [name, version] of Object.entries(deps)) {
    assert.doesNotMatch(name, /tailwind|^@astryxdesign\/(charts|vega)$/)
    if (name.startsWith('@astryxdesign/')) assert.match(version, /^\d+\.\d+\.\d+$/)
  }
})

test('build_contract serves only local hashed assets and external scripts', () => {
  checkShell(read('dist/index.html'))
})

for (const tag of [
  '<img src=https://example.org/a.png>',
  '<img srcset="/local.png 1x, https://example.org/a.png 2x">',
  '<source SRCSET = //example.org/a.png>',
]) {
  test(`build_contract rejects remote resources in ${tag}`, () => {
    assert.throws(() => checkShell(read('dist/index.html') + tag), assert.AssertionError)
  })
}

function checkShell(html) {
  assert.match(html, /<script\b/)
  assert.match(html, /rel="stylesheet"/)
  for (const [tag] of html.matchAll(/<script\b[^>]*>[\s\S]*?<\/script>/gi)) {
    assert.match(tag, /\ssrc="[^"]+"[^>]*>\s*<\/script>$/i)
  }
  // The static shell loads only the bundled JS and CSS.
  assert.doesNotMatch(html, /\s(?:imagesrcset|srcset)\s*=/i)
  let layerCount = 0
  const references = /\b(?:src|href|poster|data)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi
  for (const [, doubleQuoted, singleQuoted, unquoted] of html.matchAll(references)) {
    const url = doubleQuoted ?? singleQuoted ?? unquoted
    // check-build.mjs verifies the exact bytes against the pinned Astryx release.
    if (url === '/assets/astryx-layer.css') {
      layerCount++
      continue
    }
    assert.match(url, /^\/assets\/[\w-]+-[\w-]{8,}\.(css|js)$/)
    const asset = read('dist' + url)
    if (url.endsWith('.css')) {
      assert.doesNotMatch(asset, /(?:url\(|@import)\s*["']?(?:https?:)?\/\//i)
      assert.match(asset, /@layer reset[\s\S]*@layer astryx-base[\s\S]*@layer astryx-theme/)
    }
  }
  assert.equal(layerCount, 1)
}

test('build_contract orders precompiled styles before scoped overrides', () => {
  const imports = [...read('src/main.tsx').matchAll(/import\s+['"]([^'"]+\.css)['"]/g)]
  checkStyles(imports.map(match => match[1]))
})

function checkStyles(paths) {
  if (paths[0]?.endsWith('/fonts.css')) paths = paths.slice(1)
  assert.deepEqual(paths, [
    '@astryxdesign/core/reset.css',
    '@astryxdesign/core/astryx.css',
    '@astryxdesign/theme-neutral/theme.css',
    './theme.css',
  ])
}

test('optional font sheet appears only once and first', () => {
  const styles = ['@astryxdesign/core/reset.css', '@astryxdesign/core/astryx.css',
    '@astryxdesign/theme-neutral/theme.css', './theme.css']
  const fonts = '@astryxdesign/theme-neutral/fonts.css'
  checkStyles([fonts, ...styles])
  assert.throws(() => checkStyles([...styles, fonts]), assert.AssertionError)
  assert.throws(() => checkStyles([fonts, fonts, ...styles]), assert.AssertionError)
})
