// Screens frozen as images (ui-spec 7): the main pages light and dark, the smallest window
// (900 × 600, ui-spec 4), long host names, and the tray popover. Kept per platform in
// tests/visual/screens/<platform>/: the UI tests workflow checks the linux ones;
// `npx playwright test tests/visual --update-snapshots` writes them after a deliberate change.
import { expect, test } from "@playwright/test";
import { open } from "../e2e/app";

const PAGES = ["typical", "hosts", "host-drawer", "alerts", "programs-tree", "kperf", "kperf-net", "hosts-security", "settings", "daemon-down"];

for (const scheme of ["light", "dark"] as const) {
  test.describe(scheme, () => {
    test.use({ colorScheme: scheme });
    for (const name of PAGES) {
      test(name, async ({ page }) => {
        await open(page, name);
        await expect(page.locator(".win")).toBeVisible();
        await expect(page).toHaveScreenshot(`${name}-${scheme}.png`, { fullPage: true });
      });
    }
  });
}

test.describe("smallest window", () => {
  test.use({ viewport: { width: 900, height: 600 } });
  for (const name of ["hosts", "kperf-net", "programs-quality"]) {
    test(name, async ({ page }) => {
      await open(page, name);
      await expect(page.locator(".win")).toBeVisible();
      await expect(page).toHaveScreenshot(`${name}-900x600.png`);
    });
  }
});

test("tray popover", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 300 });
  await open(page, "typical", [], "/tray.html");
  await expect(page.getByRole("button", { name: /Open scribe/ })).toBeVisible();
  await expect(page).toHaveScreenshot("tray-typical.png");
});
