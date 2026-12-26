// The skeleton renders from a view model (phase 16 step 4): the fixture is the `typical`
// scenario's desktop screen on the Hosts page, made by scribe-ui-core (crates/ui-desktop
// functional test `fixture`), so it can't drift from the Rust view models. The full suites are
// step 7.
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import { mockActions } from "./actions";
import { scribeKey } from "../../src/lib/keys";
import type { Screen } from "../../src/lib/types";
import hosts from "../mocks/view-models/hosts.json";

const fixture = hosts as unknown as Screen;

function draw(s: Screen = fixture) {
  const onkey = vi.fn();
  const onrow = vi.fn();
  const actions = mockActions();
  render(Window, { screen: s, onkey, onrow, onexport: vi.fn(), onrows: vi.fn(), actions });
  return { onkey, onrow, actions };
}

describe("desktop skeleton", () => {
  it("draws the summary, navigation, page, status bar and key line", () => {
    draw();
    const summary = screen.getByRole("region", { name: "Summary" });
    expect(summary.querySelectorAll(".line")).toHaveLength(5);
    expect(summary.textContent).toContain("mode caution");
    expect(summary.textContent).toContain("18,342 total");

    const nav = screen.getByRole("navigation", { name: "Pages" });
    expect(within(nav).getByText("Modules")).toBeTruthy();
    expect(within(nav).getByText("Url")).toBeTruthy();
    expect(nav.querySelector('[aria-current="page"]')?.textContent).toContain("Hosts");
    // No number keys by the page names (the keys themselves work).
    expect(nav.querySelector("kbd")).toBeNull();

    expect(screen.getByRole("region", { name: "Hosts" }).textContent).toContain("api.example.com");
    expect(screen.getByRole("status").textContent).toContain("sink_spooling");
    expect(screen.getByRole("status").textContent).toContain("connected · /var/run/scribe/api.sock");
    const keys = screen.getByLabelText("Keys");
    expect(keys.textContent).toContain("mMode");
    expect(keys.textContent).not.toContain("Quit");
  });

  it("sends the key a click stands for, opens pages by their place, and row clicks by index", async () => {
    const { onkey, onrow, actions } = draw();
    await fireEvent.click(within(screen.getByLabelText("Keys")).getByText("Mode"));
    expect(onkey).toHaveBeenCalledWith("m");
    // Pages by their place in the tab row: past the tenth they have no number key.
    await fireEvent.click(within(screen.getByRole("navigation")).getByText("Alerts"));
    expect(actions.openTab).toHaveBeenCalledWith(fixture.tabs.findIndex((t) => t.label === "Alerts"));
    await fireEvent.click(within(screen.getByRole("navigation")).getByText("Doctor"));
    expect(actions.openTab).toHaveBeenCalledWith(fixture.tabs.length - 1);
    await fireEvent.click(within(screen.getByRole("table")).getByText("api.example.com"));
    expect(onrow).toHaveBeenCalledWith(0);
  });

  it("shows a countdown with its meter and the apply / cancel buttons", async () => {
    const counting: Screen = {
      ...fixture,
      status_bar: {
        ...fixture.status_bar,
        pending: [{ key: "mode", label: "mode", from: "caution", to: "alert", ms_left: 2100 }],
        text: "mode caution → alert in 3",
        tone: "countdown",
      },
    };
    const { onkey } = draw(counting);
    const bar = screen.getByRole("status");
    expect(bar.classList.contains("tone-countdown")).toBe(true);
    expect(bar.textContent).toContain("in 3 s");
    expect(bar.querySelector("progress")?.value).toBe(900);
    await fireEvent.click(within(bar).getByText("Apply now ⏎"));
    expect(onkey).toHaveBeenCalledWith("Enter");
    await fireEvent.click(within(bar).getByText("Cancel esc"));
    expect(onkey).toHaveBeenCalledWith("Escape");
  });

  it("passes scribe keys on and leaves system shortcuts alone", () => {
    const k = (key: string, mods: Partial<KeyboardEvent> = {}) =>
      scribeKey({ key, code: "", ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, isComposing: false, ...mods });
    expect(k("m")).toBe("m");
    expect(k("Escape")).toBe("Escape");
    // Every named key `key_from_dom` knows (crates/ui-desktop/tests/functional/keys.rs).
    for (const name of [
      "Enter", "Escape", "ArrowUp", "ArrowDown", "ArrowRight", "ArrowLeft",
      "PageUp", "PageDown", "Home", "End", "Backspace", "F1",
    ]) {
      expect(k(name), name).toBe(name);
    }
    expect(k("Shift")).toBeNull();
    expect(k("q", { metaKey: true })).toBeNull();
    expect(k("r", { ctrlKey: true })).toBeNull();
    // Undo works as everywhere; with Shift it is redo, which scribe has not.
    expect(k("z", { metaKey: true })).toBe("u");
    expect(k("z", { ctrlKey: true })).toBe("u");
    expect(k("Z", { metaKey: true, shiftKey: true })).toBeNull();
    // Alt picks a mode by the key's place (Option+L types ¬ on a Mac); other Alt keys stay the system's.
    expect(k("¬", { altKey: true, code: "KeyL" })).toBe("Alt+l");
    expect(k("a", { altKey: true, code: "KeyA" })).toBe("Alt+a");
    expect(k("f", { altKey: true, code: "KeyF" })).toBeNull();
  });
});
