// The flows of ui/tests/README.md in the built front end: each key or click goes to the app as
// the command it stands for, and the screen scribe-ui-core made for it is drawn.
import { expect, test } from "@playwright/test";
import { calls, fixture, open, push } from "./app";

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

test("alerts: the circle marks without selecting, the button acknowledges", async ({ page }) => {
  await open(page, "alerts", [
    { call: "mark_alert:1", then: "alerts" },
    { call: "key:a", then: "alerts-acked" },
  ]);
  const alerts = page.getByRole("region", { name: "Alerts" });
  const circles = alerts.getByRole("button", { name: /^Mark the alert/ });
  await expect(circles).toHaveText(["○", "○"]);
  await circles.nth(1).click();
  const button = alerts.getByRole("button", { name: "Acknowledge", exact: true });
  await button.click();
  expect(await calls(page)).toEqual(["mark_alert:1", "key:a"]);
  // Nothing left to acknowledge on the selected row.
  await expect(button).toBeDisabled();
});

test("alerts: Mute asks for how long, Cmd or Ctrl+Z takes it back", async ({ page }) => {
  await open(page, "alerts", [
    { call: "key:M", then: "alerts-muting" },
    { call: "key:2", then: "alerts-muted" },
    { call: "key:u", then: "alerts" },
  ]);
  const alerts = page.getByRole("region", { name: "Alerts" });
  await alerts.getByRole("button", { name: "Mute…" }).click();
  const ask = alerts.getByRole("group", { name: "Mute for how long" });
  await expect(ask.getByRole("button")).toHaveText(["1 hour", "1 day", "1 week", "Cancel"]);
  await expect(page.getByRole("button", { name: "Yes ⏎" })).toHaveCount(0);
  await ask.getByRole("button", { name: "1 day" }).click();
  await expect(alerts.getByText(/^muted /)).toBeVisible();
  await page.keyboard.press("ControlOrMeta+z");
  await expect(alerts.getByText(/^muted /)).toHaveCount(0);
  for (const name of ["Add to baseline", "Show host", "Show program", "Mark all"]) {
    await alerts.getByRole("button", { name }).click();
  }
  expect(await calls(page)).toEqual(["key:M", "key:2", "key:u", "key:b", "key:Enter", "key:p", "key:A"]);
});

test("alerts: Details shows everything about the selected alert", async ({ page }) => {
  await open(page, "alerts", [
    { call: "key:D", then: "alerts-detail" },
    { call: "key:Escape", then: "alerts" },
  ]);
  await page.getByRole("button", { name: "Details" }).click();
  const drawer = page.getByRole("complementary", { name: "Alert 2" });
  for (const text of ["Connection to a bare IP address.", "Address", "198.51.100.7", "Port", "Score", "/opt/agent/bin/agent"]) {
    await expect(drawer.getByText(text, { exact: true }).first()).toBeVisible();
  }
  await drawer.getByRole("button", { name: "Close" }).click();
  await expect(drawer).toHaveCount(0);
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

test("hosts: the type column makes room for the 24 h strip in a narrow window", async ({ page }) => {
  await open(page, "hosts");
  const list = page.getByRole("region", { name: "Hosts" });
  const type = list.getByRole("columnheader", { name: "Type" });
  await page.setViewportSize({ width: 1200, height: 760 });
  await expect(type).toBeVisible();
  await page.setViewportSize({ width: 900, height: 600 });
  await expect(type).toBeHidden();
  await expect(list.locator("td.trend").first()).toBeInViewport({ ratio: 1 });
});

test("the column sets draw the cells scribe-ui-core gives", async ({ page }) => {
  await open(page, "hosts-security");
  const heads = page.getByRole("region", { name: "Hosts" }).locator("thead th");
  await expect(heads).toHaveText(["", "Host", "Type", "Security", "Ech", "Score", "Flags", "Last▼"]);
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

test("Programs from Hosts: the arrow by the program filter goes back", async ({ page }) => {
  await open(page, "hosts-program", [{ call: "key:Backspace", then: "programs" }]);
  await page.getByRole("button", { name: "Back to Programs" }).click();
  await expect(page.getByRole("region", { name: "Programs" })).toBeVisible();
  expect(await calls(page)).toEqual(["key:Backspace"]);
  await push(page, "hosts");
  await expect(page.getByRole("button", { name: "Back to Programs" })).toHaveCount(0);
});

/** 500 hosts, as many on screen as fit, row `first` on top. */
function manyHosts(rows: number, first: number): unknown {
  const s = structuredClone(fixture("hosts")) as { page: Record<string, unknown> & { rows: Record<string, unknown>[] } };
  const row = s.page.rows[0];
  const all = Array.from({ length: 500 }, (_, i) => ({ ...row, name: `h${i}.example.com`, index: i, selected: i === first }));
  s.page = { ...s.page, all, total: 500, first, selected: first, rows: all.slice(first, first + rows) };
  return s;
}

test("Hosts scrolls with the wheel to its last row, and follows the keys", async ({ page }) => {
  await open(page, "hosts");
  const table = page.getByRole("region", { name: "Hosts" });
  const list = table.locator(".list");
  const rows = await page.evaluate(() => {
    const made = (window as unknown as { __mock: { calls: string[] } }).__mock.calls.filter((c) => c.startsWith("set_rows:"));
    return Number(made.at(-1)!.split(":")[1]);
  });
  await push(page, "many", manyHosts(rows, 0));
  const names = table.locator("tbody td.name");
  await expect(names.first()).toHaveText("h0.example.com");
  const head = (await table.locator("thead").boundingBox())!;

  await list.hover();
  await page.mouse.wheel(0, 1500);
  await expect(names.first()).toHaveText("h50.example.com");
  expect((await calls(page)).at(-1)).toBe("scroll_hosts:50");
  // The header and the rows stay in place, and new data leaves the list where it is.
  expect((await table.locator("thead").boundingBox())!.y).toBeCloseTo(head.y, 0);
  await push(page, "again", manyHosts(rows, 50));
  expect(await list.evaluate((e) => e.scrollTop)).toBe(1500);

  await page.mouse.wheel(0, 1_000_000);
  await expect(names.last()).toHaveText("h499.example.com");
  const last = (await names.last().boundingBox())!;
  const box = (await list.boundingBox())!;
  expect(last.y + last.height).toBeLessThanOrEqual(box.y + box.height + 1);

  // The keys moved the list: the scroll bar goes with it, and nothing is sent back.
  const before = (await calls(page)).length;
  await push(page, "keys", manyHosts(rows, 7));
  await expect.poll(() => list.evaluate((e) => e.scrollTop)).toBe(210);
  await page.waitForTimeout(100);
  await expect(names.first()).toHaveText("h7.example.com");
  expect((await calls(page)).length).toBe(before);
});

test("a single host opened from Programs has the way back too", async ({ page }) => {
  const screen = fixture("host-drawer") as { page: { back: boolean; process: string | null } };
  expect(screen.page.process).toBeNull();
  await open(page, "host-drawer", [{ call: "key:Backspace", then: "programs" }]);
  await expect(page.getByRole("button", { name: "Back to Programs" })).toHaveCount(0);
  await push(page, "from-tree", { ...screen, page: { ...screen.page, back: true } });
  await page.getByRole("button", { name: "Back to Programs" }).click();
  await expect(page.getByRole("region", { name: "Programs" })).toBeVisible();
});

for (const prefs of [{ scale: 100, drawer: 1000, wide: false }, { scale: 100, drawer: 340, wide: true }, { scale: 150, drawer: 1000, wide: false }]) {
  test(`wide host details leave the chart's legend free: ${JSON.stringify(prefs)}`, async ({ page }) => {
    await page.setViewportSize({ width: 900, height: 700 });
    await page.addInitScript((p) => localStorage.setItem("scribe.prefs", JSON.stringify(p)), prefs);
    await open(page, "host-drawer");
    const drawer = (await page.locator("aside.drawer").boundingBox())!;
    const pane = (await page.locator(".listpane").boundingBox())!;
    expect(pane.width).toBeGreaterThan(150);
    expect(drawer.x + drawer.width).toBeLessThanOrEqual(900);
    for (const part of await page.locator(".listchart .step, .listchart .what").all()) {
      const box = (await part.boundingBox())!;
      expect(box.x + box.width).toBeLessThanOrEqual(pane.x + pane.width + 0.5);
    }
  });
}

/** Programs with 60 rows, row `selected` selected. */
function manyPrograms(selected: number): unknown {
  const s = structuredClone(fixture("programs")) as { page: { rows: Record<string, unknown>[] } };
  const row = s.page.rows[0];
  s.page.rows = Array.from({ length: 60 }, (_, i) => ({ ...row, path: `/usr/bin/p${i}`, name: `p${i}`, index: i, selected: i === selected }));
  return s;
}

test("Programs: the table follows the selected row under its header, and a refresh leaves it alone", async ({ page }) => {
  await open(page, "programs");
  const table = page.getByRole("region", { name: "Programs" });
  const list = table.locator(".list");
  const inSight = async (name: string) => {
    const row = (await table.locator("tr.sel", { hasText: name }).boundingBox())!;
    const box = (await list.boundingBox())!;
    const head = (await table.locator("thead th").nth(1).boundingBox())!;
    expect(head.y).toBeGreaterThanOrEqual(box.y - 1);
    expect(row.y).toBeGreaterThanOrEqual(head.y + head.height - 1.5);
    expect(row.y + row.height).toBeLessThanOrEqual(box.y + box.height + 1.5);
  };
  await push(page, "many", manyPrograms(0));
  for (const i of [45, 59, 30, 0]) {
    await push(page, "many", manyPrograms(i));
    await inSight(`p${i}`);
  }
  // The title, chart and footer stay where they are.
  await expect(table.getByRole("heading", { level: 2 })).toBeInViewport();
  await expect(table.locator(".foot")).toBeInViewport();
  // Scrolled by hand: a refresh with the same selection doesn't scroll back, and the place is
  // kept while a program's hosts are shown.
  await list.evaluate((e) => (e.scrollTop = 600));
  await push(page, "many", manyPrograms(0));
  expect(await list.evaluate((e) => e.scrollTop)).toBe(600);
  await push(page, "many", manyPrograms(25));
  const top = await list.evaluate((e) => e.scrollTop);
  await push(page, "hosts-program");
  await push(page, "many", manyPrograms(25));
  expect(await list.evaluate((e) => e.scrollTop)).toBe(top);
});

test("Hosts: only whole rows are asked for, so the last one is never cut", async ({ page }) => {
  await open(page, "hosts");
  const list = page.getByRole("region", { name: "Hosts" }).locator(".list");
  await expect(list.locator("tbody tr").first()).toBeVisible();
  const asked = await page.evaluate(() => (window as unknown as { __mock: { calls: string[] } }).__mock.calls.filter((c) => c.startsWith("set_rows:")));
  const rows = Number(asked.at(-1)!.split(":")[1]);
  const fits = await list.evaluate((e) => {
    const h = (s: string) => e.querySelector(s)!.getBoundingClientRect().height;
    return (e.clientHeight - h("thead")) / (h("tbody") / e.querySelectorAll("tbody tr").length);
  });
  expect(rows).toBe(Math.floor(fits + 0.02));
});

test("kperf: rows and a ring before the values, a label explained after three seconds", async ({ page }) => {
  // With the app's own policy: styles from its file only.
  await page.route("**/", async (route) => {
    const r = await route.fetch();
    await route.fulfill({ response: r, headers: { ...r.headers(), "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self'" } });
  });
  await page.clock.install();
  await open(page, "kperf-loading");
  const kperf = page.getByRole("region", { name: "Module kperf" });
  await expect(kperf.getByRole("progressbar", { name: "Loading values" })).toBeVisible();
  await expect(kperf.getByRole("region", { name: "Connection times by host" })).toContainText("—");
  await push(page, "kperf");
  await expect(kperf.getByRole("progressbar")).toHaveCount(0);
  const label = kperf.getByText("CPU pressure", { exact: true });
  await label.hover();
  await page.clock.runFor(2900);
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await page.clock.runFor(200);
  const tip = page.getByRole("tooltip");
  await expect(tip).toContainText("wait for a CPU");
  const [l, t] = [(await label.boundingBox())!, (await tip.boundingBox())!];
  expect(Math.abs(t.x - l.x)).toBeLessThan(2);
  expect(Math.min(Math.abs(t.y - l.y - l.height), Math.abs(l.y - t.y - t.height))).toBeLessThan(8);
  // A refresh keeps it, a key takes it away.
  await push(page, "kperf");
  await expect(tip).toBeVisible();
  await page.keyboard.press("j");
  await expect(tip).toHaveCount(0);
});

/** The host details with these programs. */
function hostWith(programs: string[], name = "api.example.com"): unknown {
  const s = structuredClone(fixture("host-drawer")) as { page: { detail: { programs: string[]; name: string } } };
  Object.assign(s.page.detail, { programs, name });
  return s;
}
const LONG =
  "/Applications/Example Browser.app/Contents/Frameworks/Example Browser Framework.framework/Versions/143.0.7499.41/Helpers/Example Browser Helper.app/Contents/MacOS/Example Browser Helper";

test("host details: program names open to the whole path, an only one is open", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await open(page, "host-drawer");
  await push(page, "two", hostWith([LONG, "/usr/bin/curl"]));
  const programs = page.getByRole("complementary").getByRole("list", { name: "Programs" });
  const helper = programs.getByRole("button", { name: "Example Browser Helper", exact: false }).first();
  await expect(helper).toHaveAttribute("aria-expanded", "false");
  await expect(programs.locator(".path")).toHaveCount(0);
  await helper.click();
  await expect(programs.locator(".path")).toHaveText(LONG);
  // All of it can be read: wrapped, nothing cut.
  const lines = await programs.locator(".path").evaluate((e) => {
    const text = document.createRange();
    text.selectNodeContents(e);
    const rects = [...text.getClientRects()];
    return { over: Math.max(...rects.map((r) => r.right)) - e.getBoundingClientRect().right, high: e.clientHeight };
  });
  expect(lines.over).toBeLessThanOrEqual(0.5);
  expect(lines.high).toBeGreaterThan(40);
  await programs.getByRole("button", { name: /^Copy the path/ }).click();
  await expect(programs.getByText("Copied")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(LONG);
  // A refresh keeps it open; another host starts with its own default.
  await push(page, "two", hostWith([LONG, "/usr/bin/curl"]));
  await expect(programs.locator(".path")).toHaveCount(1);
  await push(page, "one", hostWith(["/usr/bin/curl"], "docs.example.com"));
  await expect(programs.locator(".path")).toHaveText("/usr/bin/curl");
  await programs.getByRole("button", { name: "curl", exact: false }).first().click();
  await expect(programs.locator(".path")).toHaveCount(0);
  expect(await calls(page)).toEqual([]);
});

test("every key reaches the app as itself", async ({ page }) => {
  await open(page, "hosts");
  const letters = [..."abcdeghijklmnopqrstuvwxzABDFMU/<>?0123456789f"];
  const named = ["Enter", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "PageUp", "PageDown", "Home", "End", "Backspace", "F1"];
  for (const k of [...letters, ...named, "Space", "Alt+KeyL", "Alt+KeyC", "Alt+KeyA", "ControlOrMeta+z"]) await page.keyboard.press(k);
  const sent = [...letters, ...named, " ", "Alt+l", "Alt+c", "Alt+a", "u"];
  await expect.poll(() => calls(page)).toEqual(sent.map((k) => `key:${k}`));
});

test("the keys work again after a click on a checkbox or a picker", async ({ page }) => {
  await open(page, "settings-cleanup");
  // Hold the keys: typing in the rule editor stays there, Esc gives them back.
  await page.getByRole("button", { name: "Add a rule…" }).click();
  await page.getByRole("textbox", { name: "Host", exact: true }).fill("example.com");
  await page.keyboard.press("3");
  await page.keyboard.press("Escape");
  await page.keyboard.press("3");
  await page.getByRole("checkbox", { name: "Also what keep rules hold" }).click();
  await page.keyboard.press("4");
  await page.getByRole("combobox", { name: "Delete connections older than" }).focus();
  await page.keyboard.press("5");
  await page.keyboard.press("Escape");
  await page.keyboard.press("2");
  expect((await calls(page)).filter((c) => c.startsWith("key:"))).toEqual(["key:3", "key:4", "key:2"]);
});
