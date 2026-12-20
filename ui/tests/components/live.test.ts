// The live view of phase 16 step 5b (ui-spec 2.6 tier A) drawn from view models scribe-ui-core
// made after a few refreshes of made-up traffic (ui/tests/mocks/view-models/, written by the
// crates/ui-desktop `fixture` test): rates, trend lines, the sorted column and header clicks,
// marks with their one confirmation, active only, and summary items past their limit.
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import type { Screen } from "../../src/lib/types";
import hostsLive from "../mocks/view-models/hosts-live.json";
import hostsActive from "../mocks/view-models/hosts-active.json";
import programsLive from "../mocks/view-models/programs-live.json";
import alertsMarked from "../mocks/view-models/alerts-marked.json";
import hosts from "../mocks/view-models/hosts.json";

const as = (v: unknown) => v as Screen;

function draw(s: Screen) {
  const handlers = {
    onkey: vi.fn(),
    onrow: vi.fn(),
    onsort: vi.fn(),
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
    expect(headers(table)).toEqual(["", "Host", "Conns/s▼", "Sent/s", "Last", "Security", "Trend", "Flags"]);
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
    // No inline styles (the CSP allows none).
    expect(document.querySelector("[style]")).toBeNull();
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
    expect(headers(table)).toEqual(["", "Host", "Conns", "Sent", "Last▼", "Security", "Trend", "Flags"]);
    expect(within(table).getByText("1,532")).toBeTruthy();
  });

  it("says when only active hosts are shown", () => {
    draw(as(hostsActive));
    const page = screen.getByRole("region", { name: "Hosts" });
    expect(within(page).getByText("active")).toBeTruthy();
    expect(page.querySelector(".foot")?.textContent).toContain("active since the last refresh (x)");
  });
});

describe("program list, live", () => {
  it("has the same header, rates and trend lines", () => {
    draw(as(programsLive));
    const table = within(screen.getByRole("region", { name: "Programs" })).getByRole("table");
    expect(headers(table)).toEqual(["", "Program", "Hosts", "Conns", "Sent▼", "New hosts", "Last", "Trend"]);
    const trends = [...table.querySelectorAll("td.trend")].map((td) => td.textContent ?? "");
    expect(trends.some((t) => t.length > 0)).toBe(true);
  });
});

describe("marks", () => {
  it("asks the one confirmation in the status bar, with Yes and No", async () => {
    const h = draw(as(alertsMarked));
    const page = screen.getByRole("region", { name: "Alerts" });
    expect(page.querySelectorAll("tr.marked")).toHaveLength(2);
    expect(page.textContent).toContain("2 marked");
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
