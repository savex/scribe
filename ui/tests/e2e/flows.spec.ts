// The flows of ui/tests/README.md in the built front end: each key or click goes to the app as
// the command it stands for, and the screen scribe-ui-core made for it is drawn.
import { expect, test } from "@playwright/test";
import { calls, open, push } from "./app";

test("the app starts on the Overview and the navigation sends the page's key", async ({ page }) => {
  await open(page, "typical", [{ call: "key:3", then: "hosts" }]);
  await expect(page.getByRole("navigation", { name: "Pages" }).getByRole("button", { name: /Overview/ })).toHaveAttribute("aria-current", "page");
  await page.getByRole("navigation", { name: "Pages" }).getByRole("button", { name: /Hosts/ }).click();
  await expect(page.getByRole("region", { name: "Hosts" })).toBeVisible();
  expect(await calls(page)).toEqual(["key:3"]);
});

test("switch mode: Alt+A counts down in the status bar, Apply now sends Enter", async ({ page }) => {
  await open(page, "hosts", [{ call: "key:Alt+a", then: "hosts-countdown" }]);
  await page.keyboard.press("Alt+KeyA");
  const bar = page.getByRole("status");
  await expect(bar.locator('[data-switch="mode"]')).toContainText("mode caution → alert in 3 s");
  await expect(bar.locator("progress")).toHaveAttribute("max", "3000");
  await bar.getByRole("button", { name: /Apply now/ }).click();
  expect(await calls(page)).toEqual(["key:Alt+a", "key:Enter"]);
});

test("acknowledge an alert with a, add its host to the baseline with b", async ({ page }) => {
  await open(page, "alerts", [{ call: "key:a", then: "alerts-acked" }]);
  const table = page.getByRole("region", { name: "Alerts" }).getByRole("table");
  await expect(table.locator("tbody tr.acked")).toHaveCount(1);
  await page.keyboard.press("a");
  await expect(page.getByRole("status")).toContainText("acknowledged alert 2 (AckAlert, audited)");
  await expect(table.locator("tbody tr.acked")).toHaveCount(2);
  await page.keyboard.press("b");
  expect(await calls(page)).toEqual(["key:a", "key:b"]);
});

test("marked alerts ask one confirmation with Yes / No buttons", async ({ page }) => {
  await open(page, "alerts", [
    { call: "key: ", then: "alerts" },
    { call: "key:a", then: "alerts-marked" },
  ]);
  await page.keyboard.press(" ");
  await page.keyboard.press(" ");
  await page.keyboard.press("a");
  const bar = page.getByRole("status");
  await expect(bar.getByRole("button", { name: /Yes/ })).toBeVisible();
  await bar.getByRole("button", { name: /No/ }).click();
  expect(await calls(page)).toEqual(["key: ", "key: ", "key:a", "key:Escape"]);
});

test("search: / and the text type into the search, Enter lists the matches", async ({ page }) => {
  await open(page, "hosts", [
    { call: "key:o", then: "hosts-search" },
    { call: "key:Enter", then: "hosts-searched" },
  ]);
  for (const k of ["/", "d", "o"]) await page.keyboard.press(k);
  const list = page.getByRole("region", { name: "Hosts" });
  await expect(list.locator(".search")).toHaveText("/ do▏");
  await page.keyboard.press("Enter");
  await expect(list.locator(".search")).toHaveText("“do”");
  await expect(list.locator("tbody tr")).toHaveCount(2);
  expect(await calls(page)).toEqual(["key:/", "key:d", "key:o", "key:Enter"]);
});

test("filter: f then Enter shows the new hosts only", async ({ page }) => {
  await open(page, "hosts", [{ call: "key:Enter", then: "hosts-filter-new" }]);
  await page.keyboard.press("f");
  await page.keyboard.press("Enter");
  const rows = page.getByRole("region", { name: "Hosts" }).locator("tbody tr");
  await expect(rows).toHaveCount(3);
  await expect(page.getByRole("status")).toContainText("filter: all → new");
});

test("a click on a row selects it, a click on a sortable header sorts", async ({ page }) => {
  await open(page, "hosts");
  const list = page.getByRole("region", { name: "Hosts" });
  await list.locator("tbody tr").nth(2).click();
  await list.getByRole("button", { name: /^Conns/ }).click();
  expect(await calls(page)).toEqual(["click_row:2", "sort:connections"]);
});

test("kperf: a click selects a section and the pushed screen shows its live view", async ({ page }) => {
  await open(page, "kperf");
  const kperf = page.getByRole("region", { name: "Module kperf" });
  await expect(kperf.locator("table.counters")).toContainText("22.4%");
  await kperf.getByRole("list", { name: "Sections" }).getByText("Network").click();
  expect(await calls(page)).toEqual(["click_row:6"]);
  await push(page, "kperf-net");
  await expect(kperf.locator("table.series tbody tr").first()).toContainText("connect_rtt_ms");
  await expect(kperf.getByRole("list", { name: "Sections" }).locator("[aria-current]")).toContainText("Network");
});

test("the column sets draw the cells scribe-ui-core gives", async ({ page }) => {
  await open(page, "hosts-security");
  const heads = page.getByRole("region", { name: "Hosts" }).locator("thead th");
  await expect(heads).toHaveText(["", "Host", "Security", "Ech", "Score", "Flags", "Last▼"]);
  await push(page, "programs-quality");
  const curl = page.getByRole("region", { name: "Programs" }).locator("tbody tr", { hasText: "curl" });
  await expect(curl.locator("td")).toHaveText(["", "▸curl", "1", "21 ms", "19 ms", "1", "0s"]);
});
