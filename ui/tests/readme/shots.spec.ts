// The pictures in readme.md, docs/desktop.md and docs/tui.md, made from the made-up "showcase"
// scenario: the desktop pages from the `readme-*` view models, the terminal screens from the HTML
// the test `tui::the_showcase_shows_what_the_readme_says` writes. Run by
// scripts/gen-readme-screenshots.sh, not by the UI tests.
import { fileURLToPath, pathToFileURL } from "node:url";
import { expect, test } from "@playwright/test";
import { open } from "../e2e/app";

const OUT = fileURLToPath(new URL("../../../docs/images/readme/", import.meta.url));
const TUI = process.env.SCRIBE_README_HTML ?? "";

for (const [name, scheme] of [
  ["overview", "light"],
  ["hosts", "light"],
  ["programs", "light"],
  ["alerts", "light"],
  ["kperf", "dark"],
] as const) {
  test(`desktop ${name}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await open(page, `readme-${name}`);
    await expect(page.locator(".win")).toBeVisible();
    await page.screenshot({ path: `${OUT}desktop-${name}.png`, animations: "disabled" });
  });
}

test("terminal", async ({ page }) => {
  for (const name of ["hosts", "filtered", "cleanup"]) {
    await page.goto(pathToFileURL(`${TUI}/${name}.html`).href);
    const box = await page.locator("main").boundingBox();
    if (!box) throw new Error(name);
    await page.setViewportSize({ width: Math.ceil(box.width) + 28, height: Math.ceil(box.height) + 28 });
    await page.screenshot({ path: `${OUT}tui-${name}.png` });
  }
});
