// The pages of phase 16 step 5 drawn from view models scribe-ui-core made for the mock scenarios
// (ui/tests/mocks/view-models/, written by the crates/ui-desktop `fixture` test): the Overview,
// the host drawer, a module page, Settings and the tray popover.
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import { mockActions } from "./actions";
import Tray from "../../src/lib/Tray.svelte";
import type { AppInfo, Screen } from "../../src/lib/types";
import typical from "../mocks/view-models/typical.json";
import drawer from "../mocks/view-models/host-drawer.json";
import settings from "../mocks/view-models/settings.json";
import moduleUrl from "../mocks/view-models/module-url.json";
import down from "../mocks/view-models/daemon-down.json";
import hibernating from "../mocks/view-models/hibernating.json";
import firstLaunch from "../mocks/view-models/first-launch.json";

const as = (v: unknown) => v as Screen;

function draw(s: Screen, info: AppInfo | null = null) {
  const handlers = {
    actions: mockActions(),
    onkey: vi.fn(),
    onrow: vi.fn(),
    oncontrol: vi.fn(),
    oninterfaces: vi.fn(),
    onexport: vi.fn(),
    onautostart: vi.fn(),
    onrows: vi.fn(),
  };
  render(Window, { screen: s, info, ...handlers });
  return handlers;
}

describe("Overview", () => {
  it("is the start page: figures, chart, busiest hosts, latest alerts, daemon", async () => {
    const h = draw(as(typical));
    const page = screen.getByRole("region", { name: "Overview" });
    expect(screen.getByRole("navigation").querySelector('[aria-current="page"]')?.textContent).toContain("Overview");
    expect(page.textContent).toContain("Connections");
    expect(page.textContent).toContain("18,342");
    const chart = within(page).getByRole("img");
    expect(chart.getAttribute("aria-label")).toContain("1,550 in 24h");
    expect(chart.querySelectorAll("rect.bar")).toHaveLength(24);
    // Bars are SVG attributes, never inline styles (the CSP allows none).
    expect(page.querySelector("[style]")).toBeNull();
    expect(page.textContent).toContain("central (postgres)");
    await fireEvent.click(within(page).getByText("plain.example.com"));
    expect(h.onrow).toHaveBeenCalledWith(1);
  });

  it("says what learn mode does on the first launch", () => {
    draw(as(firstLaunch));
    expect(screen.getByRole("region", { name: "Overview" }).textContent).toContain("learn mode");
  });
});

describe("host drawer", () => {
  it("sits beside the list with the host's facts, chart and keys as buttons", async () => {
    const h = draw(as(drawer));
    const d = screen.getByRole("complementary", { name: "Host api.example.com" });
    expect(d.textContent).toContain("on baseline");
    expect(d.textContent).toContain("1,532");
    expect(within(d).getByRole("img")).toBeTruthy();
    expect(screen.getByRole("region", { name: "Hosts" }).textContent).toContain("plain.example.com");
    await fireEvent.click(within(d).getByText(/Remove from baseline/));
    expect(h.onkey).toHaveBeenCalledWith("B");
    await fireEvent.click(within(d).getByLabelText("Close"));
    expect(h.onkey).toHaveBeenCalledWith("Escape");
  });
});

describe("module page", () => {
  it("shows the module's state, health and details", () => {
    draw(as(moduleUrl));
    const page = screen.getByRole("region", { name: "Module url" });
    expect(page.textContent).toContain("running");
    expect(page.textContent).toContain("Health");
  });
});

describe("Settings", () => {
  it("shows the config read only and asks twice before a reset", async () => {
    const h = draw(as(settings), { version: "0.4.0", autostart: false });
    const page = screen.getByRole("region", { name: "Settings" });
    expect(page.querySelector("pre.toml")?.textContent?.length).toBeGreaterThan(0);
    await fireEvent.click(within(page).getByText("Reset counters…"));
    expect(h.oncontrol).not.toHaveBeenCalled();
    await fireEvent.click(within(page).getByText("Click again to reset"));
    expect(h.oncontrol).toHaveBeenCalledWith("reset_counters");
    await fireEvent.click(within(page).getByText("Hibernate for 1 hour"));
    expect(h.oncontrol).toHaveBeenCalledWith("pause_hour");
    // The mode is a choice: the current one is checked, another sends its Alt key (the countdown).
    const modes = within(page).getByRole("radiogroup", { name: "Mode" });
    expect(within(modes).getByRole("radio", { name: "caution" }).getAttribute("aria-checked")).toBe("true");
    await fireEvent.click(within(modes).getByRole("radio", { name: "alert" }));
    expect(h.onkey).toHaveBeenCalledWith("Alt+a");
    const start = within(page).getByLabelText(/Start at login/) as HTMLInputElement;
    expect(start.checked).toBe(false);
    await fireEvent.click(start);
    expect(h.onautostart).toHaveBeenCalledWith(true);
    await fireEvent.click(within(page).getByText(/Export hosts/));
    expect(h.onexport).toHaveBeenCalled();
  });

  it("lists the capture adapters and sends the new choice", async () => {
    const h = draw(as(settings));
    const list = screen.getByRole("list", { name: "Capture adapters" });
    const boxes = within(list).getAllByRole("checkbox") as HTMLInputElement[];
    expect(boxes.map((b) => b.checked)).toEqual([true, true, false]);
    expect(list.textContent).toContain("192.0.2.10, 2001:db8::10");
    expect(list.textContent).toContain("disconnected");
    // Every connected adapter is the automatic choice: from there, turning Wi-Fi off keeps Ethernet.
    await fireEvent.click(boxes[1]);
    expect(h.oninterfaces).toHaveBeenCalledWith(["en0"]);
    // The box shows what scribed says until it answers.
    expect(boxes[1].checked).toBe(true);
    expect(screen.getByText("Every connected adapter, chosen automatically.")).toBeTruthy();
    expect((screen.getByText("Every connected adapter") as HTMLButtonElement).disabled).toBe(true);
  });

  it("can't change start at login before the app said how it is", () => {
    draw(as(settings), null);
    expect((screen.getByLabelText(/Start at login/) as HTMLInputElement).disabled).toBe(true);
  });
});

describe("tray popover", () => {
  function tray(s: Screen) {
    const onopen = vi.fn();
    const oncontrol = vi.fn();
    render(Tray, { tray: s.tray, onopen, oncontrol });
    return { onopen, oncontrol, el: screen.getByRole("region", { name: "scribe" }) };
  }

  it("shows the state, mode, connections and the newest open alert", async () => {
    const t = tray(as(typical));
    expect(t.el.textContent).toContain("degraded");
    expect(t.el.textContent).toContain("18,342");
    expect(t.el.textContent).toContain("198.51.100.7");
    await fireEvent.click(within(t.el).getByText("Pause 1 h"));
    expect(t.oncontrol).toHaveBeenCalledWith("pause_hour");
    await fireEvent.click(within(t.el).getByText("Open scribe"));
    expect(t.onopen).toHaveBeenCalled();
  });

  it("offers Wake up while hibernating and nothing but Open when scribed is down", () => {
    const h = tray(as(hibernating));
    expect(within(h.el).getByText("Wake up")).toBeTruthy();
    h.el.remove();
    const d = tray(as(down));
    expect(d.el.textContent).toContain("not running");
    expect(within(d.el).queryByText("Pause 1 h")).toBeNull();
  });
});
