import fs from 'node:fs';
import { defineConfig, devices } from '@playwright/test';

const LOCAL_CHROME_PATH = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const useLocalChrome =
  !process.env.CI && process.platform === 'win32' && fs.existsSync(LOCAL_CHROME_PATH);

if (!process.env.NO_PROXY) {
  process.env.NO_PROXY = '127.0.0.1,localhost';
}

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 30_000,
  fullyParallel: true,
  retries: process.env.CI ? 2 : 0,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    trace: 'on-first-retry'
  },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        ...(useLocalChrome ? { channel: 'chrome' } : {}),
        launchOptions: {
          args: ['--proxy-bypass-list=127.0.0.1,localhost']
        }
      }
    }
  ],
  webServer: {
    command: 'node src/server.js',
    url: 'http://127.0.0.1:4173/api/health',
    reuseExistingServer: false,
    stdout: 'pipe',
    stderr: 'pipe',
    env: {
      PORT: '4173',
      HOST: '127.0.0.1',
      OPENAI_API_KEY: '',
      NO_PROXY: '127.0.0.1,localhost'
    }
  }
});
