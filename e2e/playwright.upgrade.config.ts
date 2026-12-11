import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'upgrade',
  // Refuses to run the suite anywhere but a disposable GitHub-hosted runner (lib/host.ts).
  globalSetup: './lib/global-setup.ts',
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 120_000,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: process.env.RW_BASE_URL ?? 'https://127.0.0.1:9473',
    ignoreHTTPSErrors: true,
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
