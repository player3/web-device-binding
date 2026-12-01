import { existsSync } from 'node:fs'
import { defineConfig } from '@playwright/test'

const origin = 'http://127.0.0.1:4173'
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ??
  (existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined)
export default defineConfig({
  testDir: './e2e',
  timeout: 45_000,
  use: { baseURL: origin, launchOptions: { executablePath } },
  webServer: {
    command: 'npm start',
    url: origin + '/api/health',
    env: { PORT: '4173', NODE_ENV: 'test', APP_ORIGIN: origin, DB_PATH: ':memory:' },
    reuseExistingServer: false,
  },
})
