import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: './classroom-tests',
  use: { baseURL: 'http://localhost:4290/crypto-lab-frozen-heart/' },
  webServer: {
    command: 'npm run dev -- --port 4290 --strictPort',
    url: 'http://localhost:4290/crypto-lab-frozen-heart/',
    timeout: 120_000,
  },
})
