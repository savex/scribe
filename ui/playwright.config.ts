// Playwright for the desktop front end (ui-spec 7, phase 16 step 7): the built pages in Chromium
// with the Tauri IPC mocked from the view models scribe-ui-core made for the mock scenarios
// (tests/mocks/view-models/). tests/e2e: flows (keys and clicks sent, the next screen drawn);
// tests/visual: screenshots kept per platform in tests/visual/screens/, light and dark, the
// smallest window, long names. Run in the UI tests workflow; locally `npm run e2e`.
import { defineConfig, devices } from "@playwright/test";

const PORT = 4173;

export default defineConfig({
  testDir: "tests",
  testMatch: ["e2e/**/*.spec.ts", "visual/**/*.spec.ts"],
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  snapshotPathTemplate: "{testDir}/visual/screens/{platform}/{arg}{ext}",
  expect: {
    toHaveScreenshot: { maxDiffPixelRatio: 0.002, animations: "disabled", caret: "hide" },
  },
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    ...devices["Desktop Chrome"],
    viewport: { width: 1200, height: 760 },
    // Times are shown in the computer's zone.
    timezoneId: "UTC",
    locale: "en-US",
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium" }],
  webServer: {
    // What ships: the built dist/ (the app embeds it), served by Vite's preview server.
    command: `npx vite build && npx vite preview --port ${PORT} --strictPort --host 127.0.0.1`,
    url: `http://127.0.0.1:${PORT}`,
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
});
