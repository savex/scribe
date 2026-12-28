// The live view of phase 16 step 5b (ui-spec 2.6 tier A) drawn from view models scribe-ui-core
// made after a few refreshes of made-up traffic (ui/tests/mocks/view-models/, written by the
// crates/ui-desktop `fixture` test): rates, trend lines, the sorted column and header clicks,
// marks with their one confirmation, active only, and summary items past their limit.
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import { mockActions } from "./actions";
import type { Screen } from "../../src/lib/types";
import hostsLive from "../mocks/view-models/hosts-live.json";
import hostsActive from "../mocks/view-models/hosts-active.json";
import programsLive from "../mocks/view-models/programs-live.json";
import alertsMarked from "../mocks/view-models/alerts-marked.json";
import hosts from "../mocks/view-models/hosts.json";
import programs from "../mocks/view-models/programs.json";
import alerts from "../mocks/view-models/alerts.json";
import hostsFilterNew from "../mocks/view-models/hosts-filter-new.json";

const as = (v: unknown) => v as Screen;

function draw(s: Screen) {
  const handlers = {
    actions: mockActions(),
    onkey: vi.fn(),
    onrow: vi.fn(),
    onsort: vi.fn(),
    onfilter: vi.fn(),
    oncontrol: vi.fn(),
    onexport: vi.fn(),
    onautostart: vi.fn(),
    onrows: vi.fn(),
  };
  render(Window, { screen: s, info: null, ...handlers });
  return handlers;
}

const headers = (table: HTMLElement) => [...table.querySelectorAll("th")].map((th) => th.textContent?.trim() ?? "");

describe("host list, live", () => {
  it("shows per-second rates, trend lines, the mark and the followed host", () => {
    draw(as(hostsLive));
    const page = screen.getByRole("region", { name: "Hosts" });
    const table = within(page).getByRole("table");
    expect(headers(table)).toEqual(["", "Host", "Type", "Conns/s▼", "Sent/s", "Last", "Security", "Trend", "Flags"]);
    expect(table.querySelector('th[aria-sort="descending"]')?.textContent).toContain("Conns/s");
    const api = within(table).getByText("api.example.com").closest("tr")!;
    expect(api.textContent).toContain("1.5");
    expect(api.textContent).toContain("776B/s");
    expect(api.querySelector("td.trend")?.textContent).toMatch(/^[▁▂▃▄▅▆▇█]{6}$/);
    const marked = table.querySelectorAll("tr.marked");
    expect(marked).toHaveLength(1);
    expect(marked[0].textContent).toContain("●");
    expect(marked[0].textContent).toContain("plain.example.com");
    expect(page.textContent).toContain("1 marked");
    expect(page.textContent).toContain("following 198.51.100.7");
    // The key line shows the switches that are on.
    const on = [...screen.getByLabelText("Keys").querySelectorAll("button.on")].map((b) => b.textContent);
    expect(on).toContain("dPerSec");
    expect(on).toContain("FFollow");
    // No inline styles (the CSP allows none); only the box the host list scrolls in gets its height,
    // through the style object, which the CSP allows.
    const styled = [...document.querySelectorAll("[style]")];
    expect(styled.map((e) => e.getAttribute("style"))).toEqual([expect.stringMatching(/^height: \d+px;$/)]);
    expect(styled[0].querySelector(":scope > .pin > table")).not.toBeNull();
  });

  it("sorts by a column header click and leaves other columns alone", async () => {
    const h = draw(as(hostsLive));
    const table = within(screen.getByRole("region", { name: "Hosts" })).getByRole("table");
    await fireEvent.click(within(table).getByRole("button", { name: "Sent/s" }));
    expect(h.onsort).toHaveBeenCalledWith("sent");
    await fireEvent.click(within(table).getByRole("button", { name: "Conns/s▼" }));
    expect(h.onsort).toHaveBeenCalledWith("connections");
    expect(within(table).queryByRole("button", { name: "Security" })).toBeNull();
    expect(h.onsort).toHaveBeenCalledTimes(2);
  });

  it("shows totals before the d switch, with the default sort's arrow on Last", () => {
    draw(as(hosts));
    const table = within(screen.getByRole("region", { name: "Hosts" })).getByRole("table");
    expect(headers(table)).toEqual(["", "Host", "Type", "Conns", "Sent", "Last▼", "Security", "Last 24 h", "Flags"]);
    expect(within(table).getByText("1,532")).toBeTruthy();
    // Each row's last 24 hours, a cell an hour; the chart above has the selected row's part.
    const api = within(table).getByText("api.example.com").closest("tr")!;
    expect(within(api).getByRole("img", { name: "1,532 connections in 24 hours" }).querySelectorAll("rect")).toHaveLength(24);
    expect(api.querySelectorAll("svg.strip rect.s6").length).toBeGreaterThan(0);
    const page = screen.getByRole("region", { name: "Hosts" });
    expect(page.querySelector(".listchart .what")?.textContent).toContain("1,532 of 1,550 connections in 24 h");
  });

  it("says when only active hosts are shown", () => {
    draw(as(hostsActive));
    const page = screen.getByRole("region", { name: "Hosts" });
    expect(within(page).getByRole("button", { name: "Active" }).getAttribute("aria-pressed")).toBe("true");
    expect(page.querySelector(".foot")?.textContent).toContain("active since the last refresh (x)");
  });
});

describe("program list, live", () => {
  it("has the same header, rates and trend lines", () => {
    draw(as(programsLive));
    const table = within(screen.getByRole("region", { name: "Programs" })).getByRole("table");
    expect(headers(table)).toEqual(["", "Program", "Hosts", "Conns", "Sent▼", "New hosts", "Last", "Last 24 h"]);
    const curl = within(table).getByText("curl").closest("tr")!;
    expect(within(curl).getByRole("img", { name: "1,400 connections in 24 hours" })).toBeTruthy();
  });
});

describe("marks", () => {
  it("asks the one confirmation in the status bar, with Yes and No", async () => {
    const h = draw(as(alertsMarked));
    const page = screen.getByRole("region", { name: "Alerts" });
    expect(page.querySelectorAll("tr.marked")).toHaveLength(2);
    expect(page.textContent).toContain("2 marked");
    expect([...page.querySelectorAll("tr.marked .markbox")].map((b) => b.textContent)).toEqual(["●", "●"]);
    await fireEvent.click(within(page).getByRole("button", { name: "Acknowledge 2 marked" }));
    expect(h.onkey).toHaveBeenLastCalledWith("a");
    const bar = screen.getByRole("status");
    expect(bar.textContent).toContain("acknowledge");
    expect(bar.textContent).toContain("marked?");
    await fireEvent.click(within(bar).getByText(/Yes/));
    expect(h.onkey).toHaveBeenCalledWith("Enter");
    await fireEvent.click(within(bar).getByText(/No/));
    expect(h.onkey).toHaveBeenCalledWith("Escape");
  });
});

describe("summary", () => {
  it("draws the new/s trend line and colours items past their limit", () => {
    draw(as(hostsLive));
    const summary = screen.getByRole("region", { name: "Summary" });
    expect(within(summary).getByLabelText("new flows per second, last polls").textContent).toMatch(/^[▁▂▃▄▅▆▇█]+$/);
    // The central sink's spool grew since the last poll: an error.
    const central = within(summary).getByText(/central postgres degraded/);
    expect(central.className).toContain("c-err");
  });
});

describe("connection types", () => {
  it("shows each host's types and sends the picked type like a filter button", async () => {
    const h = draw(as(hosts));
    const page = screen.getByRole("region", { name: "Hosts" });
    const row = within(page).getByText("plain.example.com").closest("tr")!;
    expect(row.textContent).toContain("HTTP, HTTPS");
    const pick = within(page).getByRole("combobox", { name: "Type" }) as HTMLSelectElement;
    expect(pick.selectedOptions[0].textContent).toBe("Any type");
    await fireEvent.change(pick, { target: { value: "hosts:type:dns" } });
    expect(h.onfilter).toHaveBeenCalledWith("hosts:type:dns");
  });
});

describe("filters", () => {
  const pressed = (group: HTMLElement) =>
    [...group.querySelectorAll("button")].map((b) => `${b.textContent}${b.getAttribute("aria-pressed") === "true" ? "*" : ""}`);

  it("shows the hosts, alerts and programs filters above the lists and sends a click's id", async () => {
    let h = draw(as(hosts));
    let group = screen.getByRole("group", { name: "Hosts filter" });
    expect(pressed(group)).toEqual(["Active", "New", "Flagged", "All*"]);
    await fireEvent.click(within(group).getByText("Flagged"));
    expect(h.onfilter).toHaveBeenCalledWith("hosts:flagged");
    document.body.innerHTML = "";

    draw(as(hostsFilterNew));
    expect(pressed(screen.getByRole("group", { name: "Hosts filter" }))).toEqual(["Active", "New✕*", "Flagged", "All"]);
    document.body.innerHTML = "";

    // Every filter that is on has a ✕, and a click on it takes that one away.
    const busy = structuredClone(hostsFilterNew) as unknown as { page: { search: string; process: string; types: { id: string; on: boolean; clear: string | null }[] } };
    busy.page.search = "api";
    busy.page.process = "/usr/bin/curl";
    for (const t of busy.page.types) {
      t.on = t.id === "hosts:type:dns";
      t.clear = t.on ? "hosts:type:all" : null;
    }
    h = draw(as(busy));
    await fireEvent.click(screen.getByRole("button", { name: "New" }));
    expect(h.onfilter).toHaveBeenLastCalledWith("hosts:any");
    await fireEvent.click(screen.getByRole("button", { name: "Show every type" }));
    expect(h.onfilter).toHaveBeenLastCalledWith("hosts:type:all");
    await fireEvent.click(screen.getByRole("button", { name: "Clear the search" }));
    expect(h.actions.clearSearch).toHaveBeenCalled();
    await fireEvent.click(screen.getByRole("button", { name: "Show every program's hosts" }));
    expect(h.actions.clearProcess).toHaveBeenCalled();
    document.body.innerHTML = "";

    h = draw(as(alerts));
    group = screen.getByRole("group", { name: "Alerts filter" });
    expect(pressed(group)).toEqual(["Open", "Acknowledged", "All*"]);
    await fireEvent.click(within(group).getByText("Open"));
    expect(h.onfilter).toHaveBeenCalledWith("alerts:open");
    document.body.innerHTML = "";

    h = draw(as(programs));
    group = screen.getByRole("group", { name: "Programs filter" });
    expect(pressed(group)).toEqual(["Active", "All*"]);
    await fireEvent.click(within(group).getByText("Active"));
    expect(h.onfilter).toHaveBeenCalledWith("programs:active");
  });
});

describe("columns", () => {
  it("keep fixed widths, and a header's grip resizes its column (the last one takes the rest)", async () => {
    localStorage.clear();
    draw(as(programs));
    const table = within(screen.getByRole("region", { name: "Programs" })).getByRole("table");
    expect(table.classList.contains("fixed")).toBe(true);
    const cols = [...table.querySelectorAll("col")];
    expect(cols[1].getAttribute("width")).toBe("240");
    expect(cols[cols.length - 1].hasAttribute("width")).toBe(false);
    const grip = table.querySelector('.grip[data-column="program"]') as HTMLElement;
    await fireEvent.pointerDown(grip, { clientX: 100, pointerId: 1 });
    await fireEvent.pointerMove(grip, { clientX: 160, pointerId: 1 });
    await fireEvent.pointerUp(grip, { pointerId: 1 });
    expect(cols[1].getAttribute("width")).toBe("300");
    expect(JSON.parse(localStorage.getItem("scribe.columns") ?? "{}").programs.program).toBe(300);
    // Never narrower than 40; a double click gives the default back.
    await fireEvent.pointerDown(grip, { clientX: 300, pointerId: 1 });
    await fireEvent.pointerMove(grip, { clientX: 0, pointerId: 1 });
    await fireEvent.pointerUp(grip, { pointerId: 1 });
    expect(cols[1].getAttribute("width")).toBe("40");
    await fireEvent.dblClick(grip);
    expect(cols[1].getAttribute("width")).toBe("240");
    // Alerts and Hosts resize the same way.
    document.body.innerHTML = "";
    draw(as(alerts));
    const alertTable = within(screen.getByRole("region", { name: "Alerts" })).getByRole("table");
    expect(headers(alertTable)).toEqual(["", "When", "Host", "Reason", "Process"]);
    expect(alertTable.querySelectorAll(".grip")).toHaveLength(3);
  });
});
