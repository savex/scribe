// Screens frozen as images (ui-spec 7): the main pages light and dark, the smallest window
// (900 × 600, ui-spec 4), larger text, the expanded host details, long host names, and the tray
// popover. Kept per platform in
// tests/visual/screens/<platform>/: the UI tests workflow checks the linux ones;
// `npx playwright test tests/visual --update-snapshots` writes them after a deliberate change.
import { expect, test } from "@playwright/test";
import { fixture, open, push } from "../e2e/app";

const PAGES = ["typical", "hosts", "hosts-domains", "hosts-filtered", "host-drawer", "alerts", "alerts-muting", "alerts-cleanup", "alerts-detail", "programs-tree", "programs-search", "kperf", "kperf-net", "kperf-loading", "hosts-security", "settings", "settings-mode-picked", "daemon-down", "doctor", "module-off", "settings-edit-bad", "hosts-program"];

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
  for (const name of ["typical", "hosts", "kperf-net", "programs-quality"]) {
    test(name, async ({ page }) => {
      await open(page, name);
      await expect(page.locator(".win")).toBeVisible();
      await expect(page).toHaveScreenshot(`${name}-900x600.png`);
    });
  }
});

// The Overview at the smallest window with larger text (Settings > Text size), and the host
// details expanded; both are kept in the web view's storage.
for (const [name, prefs] of [
  ["typical-900x600-125", { scale: 125, drawer: 340, wide: false }],
  ["host-drawer-wide", { scale: 100, drawer: 340, wide: true }],
  ["host-drawer-900x600-wide", { scale: 100, drawer: 340, wide: true }],
] as const) {
  test(name, async ({ page }) => {
    if (name.includes("900x600")) await page.setViewportSize({ width: 900, height: 600 });
    await page.addInitScript((p) => localStorage.setItem("scribe.prefs", JSON.stringify(p)), prefs);
    await open(page, name.startsWith("typical") ? "typical" : "host-drawer");
    await expect(page.locator(".win")).toBeVisible();
    await expect(page).toHaveScreenshot(`${name}.png`);
  });
}

for (const scheme of ["light", "dark"] as const) {
  test(`history card: a counted cleanup and the rule form, ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.setViewportSize({ width: 1200, height: 1700 });
    await open(page, "settings-cleanup");
    await page.getByRole("button", { name: "Add a rule…" }).click();
    const card = page.locator(".card.history");
    await page.mouse.move(0, 0);
    await expect(card).toHaveScreenshot(`history-card-${scheme}.png`);
  });
}

test("host details: a long program path, open", async ({ page }) => {
  await open(page, "host-drawer");
  const screen = fixture("host-drawer") as { page: { detail: { programs: string[] } } };
  screen.page.detail.programs = [
    "/usr/bin/curl",
    "/Applications/Example Browser.app/Contents/Frameworks/Example Browser Framework.framework/Versions/143.0.7499.41/Helpers/Example Browser Helper.app/Contents/MacOS/Example Browser Helper",
  ];
  await push(page, "long", screen);
  await page.getByRole("button", { name: "Example Browser Helper" }).click();
  await page.mouse.move(0, 0);
  await expect(page).toHaveScreenshot("host-drawer-path.png");
});

test("tray popover", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 300 });
  await open(page, "typical", [], "/tray.html");
  await expect(page.getByRole("button", { name: /Open scribe/ })).toBeVisible();
  await expect(page).toHaveScreenshot("tray-typical.png");
});
