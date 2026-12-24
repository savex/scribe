// The flows of ui/tests/README.md in the built front end: each key or click goes to the app as
// the command it stands for, and the screen scribe-ui-core made for it is drawn.
import { expect, test } from "@playwright/test";
import { calls, open, push } from "./app";

test("the app starts on the Overview and the navigation opens pages by their place", async ({ page }) => {
  await open(page, "typical", [{ call: "open_tab:2", then: "hosts" }]);
  await expect(page.getByRole("navigation", { name: "Pages" }).getByRole("button", { name: /Overview/ })).toHaveAttribute("aria-current", "page");
  await page.getByRole("navigation", { name: "Pages" }).getByRole("button", { name: /Hosts/ }).click();
  await expect(page.getByRole("region", { name: "Hosts" })).toBeVisible();
  expect(await calls(page)).toEqual(["open_tab:2"]);
});

test("Doctor is last in the navigation and says what to do", async ({ page }) => {
  await open(page, "typical", [{ call: "open_tab:10", then: "doctor" }]);
  await page.getByRole("navigation", { name: "Pages" }).getByRole("button", { name: /Doctor/ }).click();
  const doctor = page.getByRole("region", { name: "Doctor" });
  await expect(doctor).toContainText("Event sink central is degraded");
  await expect(doctor).toContainText("scribe modules enable kperf");
  expect(await calls(page)).toEqual(["open_tab:10"]);
});

test("a module that is off: its description and the switch that turns it on", async ({ page }) => {
  await open(page, "module-off");
  await expect(page.getByText(/Spots programs that look up names over encrypted DNS/)).toBeVisible();
  await page.getByRole("switch").click();
  expect(await calls(page)).toEqual(["set_module:encdns true"]);
});

test("the config editor: Edit, typing is checked, Save once the check passed", async ({ page }) => {
  await open(page, "settings", [
    { call: "edit_config:", then: "settings-edit" },
    { call: "config_text:", then: "settings-edit-ok" },
  ]);
  await page.getByRole("button", { name: "Edit" }).click();
  const area = page.getByRole("textbox", { name: "scribe.toml" });
  await expect(area).toBeVisible();
  await expect(page.getByRole("button", { name: "Save…" })).toBeDisabled();
  // The same change the fixture's check was made for, so Save opens.
  const text = await area.inputValue();
  await area.fill(text.replace('mode = "caution"', 'mode = "learn"'));
  await expect(page.getByText(/ok — applies at once: mode/)).toBeVisible();
  await page.getByRole("button", { name: "Save…" }).click();
  expect(await calls(page)).toEqual(["edit_config:", "config_text:", "save_config:"]);
});

test("Hosts from Programs: the program filter by the title, its ✕ shows every program", async ({ page }) => {
  await open(page, "hosts-program", [{ call: "clear_process:", then: "hosts" }]);
  const title = page.getByRole("region", { name: "Hosts" }).getByRole("heading", { level: 2 });
  await expect(title).toContainText("program: curl");
  await title.getByRole("button", { name: "Show every program's hosts" }).click();
  await expect(title).not.toContainText("program:");
  expect(await calls(page)).toEqual(["clear_process:"]);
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
  // The active search sits by the title with a close icon.
  const chip = list.locator(".chip");
  await expect(chip).toContainText("“do”");
  await expect(chip.getByRole("button", { name: "Clear the search" })).toBeVisible();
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
  await expect(kperf.getByRole("region", { name: "How full?" })).toContainText("22.4%");
  await kperf.getByRole("list", { name: "Sections" }).getByText("Network").click();
  expect(await calls(page)).toEqual(["click_row:6"]);
  await push(page, "kperf-net");
  await expect(kperf.getByRole("region", { name: "Connection times by host" })).toContainText("api.example.com");
  await expect(kperf.getByRole("list", { name: "Sections" }).locator("[aria-current]")).toContainText("Network");
});

test("hosts: the chart above the list has the selected row's part", async ({ page }) => {
  await open(page, "hosts");
  const hosts = page.getByRole("region", { name: "Hosts" });
  await expect(hosts.locator(".listchart .what")).toHaveText(/api\.example\.com\s*1,532 of 1,550 connections in 24 h/);
  await expect(hosts.locator("tbody tr").first().locator("svg.strip rect")).toHaveCount(24);
});

test("the column sets draw the cells scribe-ui-core gives", async ({ page }) => {
  await open(page, "hosts-security");
  const heads = page.getByRole("region", { name: "Hosts" }).locator("thead th");
  await expect(heads).toHaveText(["", "Host", "Security", "Ech", "Score", "Flags", "Last▼"]);
  await push(page, "programs-quality");
  const curl = page.getByRole("region", { name: "Programs" }).locator("tbody tr", { hasText: "curl" });
  await expect(curl.locator("td")).toHaveText(["", "▸curl", "1", "21 ms", "19 ms", "1", "0s"]);
});

test("the arrow keys open and close a program's hosts", async ({ page }) => {
  await open(page, "programs", [
    { call: "key:ArrowRight", then: "programs-tree" },
    { call: "key:ArrowLeft", then: "programs" },
  ]);
  const table = page.getByRole("region", { name: "Programs" });
  await expect(table).toBeVisible();
  await expect(table).not.toContainText("▾");
  await page.keyboard.press("ArrowRight");
  await expect(table).toContainText("▾");
  await page.keyboard.press("ArrowLeft");
  await expect(table).not.toContainText("▾");
  expect(await calls(page)).toEqual(["key:ArrowRight", "key:ArrowLeft"]);
});
