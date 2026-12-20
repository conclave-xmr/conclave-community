import { defineConfig } from '@playwright/test'

export default defineConfig({
  testMatch: 'tests/embedded.spec.ts',
  timeout: 90_000,
  expect: { timeout: 10_000 },
  use: { channel: process.env.PLAYWRIGHT_CHANNEL || 'chrome', serviceWorkers: 'block', actionTimeout: 10_000 },
  outputDir: process.env.CV_TEST_OUTPUT,
})
