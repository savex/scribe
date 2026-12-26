// kperf's page and the host and program column sets of phase 16 step 6, drawn from view models
// scribe-ui-core made (ui/tests/mocks/view-models/, written by the crates/ui-desktop `fixture`
// test).
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import { mockActions } from "./actions";
import type { Screen } from "../../src/lib/types";
import kperf from "../mocks/view-models/kperf.json";
import kperfNet from "../mocks/view-models/kperf-net.json";
import hostsSecurity from "../mocks/view-models/hosts-security.json";
import programsQuality from "../mocks/view-models/programs-quality.json";

const as = (v: unknown) => v as Screen;

function draw(s: Screen) {
  const handlers = {
    actions: mockActions(),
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

const cellTexts = (row: Element) => [...row.querySelectorAll("td")].map((td) => td.textContent?.replace(/[▸▾]/g, "").trim());

describe("kperf page", () => {
  it("lists the summary and the sections with their modes, the values by question beside them", () => {
    draw(as(kperf));
    const page = screen.getByRole("region", { name: "Module kperf" });
    const list = within(page).getByRole("list", { name: "Sections" });
    const rows = within(list).getAllByRole("listitem");
    expect(rows.map((r) => r.firstElementChild?.textContent)).toEqual([
      "Summary", "CPU", "Scheduler", "System calls", "File systems", "Disk", "Network", "Memory", "Tracepoints",
    ]);
    expect(rows[0].getAttribute("aria-current")).toBe("true");
    expect(rows[3].textContent).toContain("off");
    expect(rows[6].textContent).toContain("log");
    // The values by question; a section that is off has none.
    const groups = page.querySelectorAll(".group h4");
    expect([...groups].map((g) => g.firstChild?.textContent)).toEqual(["How full?", "How slow?", "How busy?", "Anything failing?", "Also"]);
    const full = within(page).getByRole("region", { name: "How full?" });
    expect(full.textContent).toContain("22.4%");
    const pressure = within(full).getByRole("img", { name: "CPU pressure · 3.10% · limit 40%" });
    expect(pressure.querySelector(".limit")?.getAttribute("x")).toBe("400");
    const busy = within(page).getByRole("region", { name: "How busy?" });
    expect(busy.textContent).not.toContain("System calls");
    expect(within(busy).getByRole("img", { name: "Last 3 readings of Switches" })).toBeTruthy();
    expect(within(page).getByRole("table", { name: "Captures" }).textContent).toContain("20231115-083000");
  });

  it("selects a section on a click", async () => {
    const h = draw(as(kperf));
    const list = screen.getByRole("list", { name: "Sections" });
    await fireEvent.click(within(list).getByText("Network"));
    expect(h.onrow).toHaveBeenCalledWith(6);
  });

  it("splits a section into traffic, errors and times by host and resolver", () => {
    draw(as(kperfNet));
    const page = screen.getByRole("region", { name: "Module kperf" });
    const row = (group: string, name: string) =>
      [...within(page).getByRole("region", { name: group }).querySelectorAll("tbody tr")].find((r) => r.textContent?.includes(name))!;
    expect(cellTexts(row("Traffic per interface", "eth0")).slice(0, 3)).toEqual(["eth0", "892K/s", "134K/s"]);
    const api = row("Connection times by host", "api.example.com");
    expect(cellTexts(api).slice(0, 5)).toEqual(["api.example.com", "18 ms", "42 ms", "130 ms", "42"]);
    // The bar from p50 to p90 and the line on to the longest.
    expect(Number(api.querySelector(".far")?.getAttribute("x2"))).toBeGreaterThan(Number(api.querySelector(".fill")?.getAttribute("x")));
    expect(row("DNS by resolver", "192.0.2.53").querySelector(".limit")).toBeTruthy();
    expect(within(page).getByRole("region", { name: "Errors" }).textContent).toContain("limit 5%");
    expect(within(page).getByRole("list", { name: "Sections" }).querySelector("[aria-current]")?.textContent).toContain("Network");
  });
});

describe("column sets", () => {
  it("draws the security columns of Hosts from the cells", () => {
    draw(as(hostsSecurity));
    const table = within(screen.getByRole("region", { name: "Hosts" })).getByRole("table");
    const heads = [...table.querySelectorAll("thead th")].map((th) => th.textContent?.trim()).slice(1);
    expect(heads.map((h) => h?.replace(/[▲▼]/g, ""))).toEqual(["Host", "Type", "Security", "Ech", "Score", "Flags", "Last"]);
    const plain = [...table.querySelectorAll("tbody tr")].find((r) => r.textContent?.includes("198.51.100.7"));
    expect(plain && cellTexts(plain).slice(1, 6)).toEqual(["198.51.100.7", "Other", "plain", "—", "80"]);
  });

  it("draws the quality columns of Programs, an open program's hosts too", () => {
    draw(as(programsQuality));
    const table = within(screen.getByRole("region", { name: "Programs" })).getByRole("table");
    const rows = [...table.querySelectorAll("tbody tr")];
    const curl = rows.find((r) => r.textContent?.includes("curl"));
    expect(curl && cellTexts(curl).slice(1)).toEqual(["curl", "1", "21 ms", "19 ms", "1", "0s"]);
    const docs = rows.find((r) => r.classList.contains("tree") && r.textContent?.includes("docs.example.com"));
    expect(docs && cellTexts(docs).slice(1)).toEqual(["docs.example.com", "", "—", "9.20 ms", "—", "5m"]);
    expect(screen.getByText(/quality columns \(v\)/)).toBeTruthy();
  });
});
