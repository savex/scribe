// The desktop round of 2026-12-21, drawn from view models scribe-ui-core made for the mock
// scenarios: Doctor, a module that is off (description and switch), the program filter on Hosts
// with its close icon, Settings' text size and config editor, the host drawer's resize and
// expand, and a program's trend opened under its row.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import { mockActions } from "./actions";
import { prefs, setDrawer, setScale, setWide } from "../../src/lib/prefs.svelte";
import type { Screen } from "../../src/lib/types";
import doctor from "../mocks/view-models/doctor.json";
import doctorDown from "../mocks/view-models/doctor-down.json";
import moduleOff from "../mocks/view-models/module-off.json";
import hostsProgram from "../mocks/view-models/hosts-program.json";
import settings from "../mocks/view-models/settings.json";
import settingsEdit from "../mocks/view-models/settings-edit.json";
import settingsOk from "../mocks/view-models/settings-edit-ok.json";
import settingsBad from "../mocks/view-models/settings-edit-bad.json";
import drawer from "../mocks/view-models/host-drawer.json";
import programs from "../mocks/view-models/programs-live.json";

const as = (v: unknown) => v as Screen;

function draw(s: Screen) {
  const actions = mockActions();
  const handlers = {
    onkey: vi.fn(),
    onrow: vi.fn(),
    onexport: vi.fn(),
    onrows: vi.fn(),
    actions,
  };
  const view = render(Window, { screen: s, info: null, ...handlers });
  return { ...handlers, view };
}

beforeEach(() => {
  localStorage.clear();
  setScale(100);
  setDrawer(340);
  setWide(false);
});

describe("Doctor", () => {
  it("lists what needs attention, problems counted, each with what to do", () => {
    draw(as(doctor));
    const page = screen.getByLabelText("Doctor", { selector: "section" });
    expect(within(page).getByText("1 to look at")).toBeTruthy();
    expect(within(page).getByText("Event sink central is degraded")).toBeTruthy();
    expect(within(page).getByText(/EncDNS is built in but off/)).toBeTruthy();
    expect(within(page).getAllByText(/scribe modules enable encdns/).length).toBe(1);
  });

  it("works when scribed can't be reached, saying how to start it", () => {
    draw(as(doctorDown));
    const page = screen.getByLabelText("Doctor", { selector: "section" });
    expect(within(page).getByText(/scribed isn't running or can't be reached/)).toBeTruthy();
    expect(within(page).getByText(/systemctl start scribed/)).toBeTruthy();
  });
});

describe("modules", () => {
  it("say what they are for and turn on with their switch", async () => {
    const { actions } = draw(as(moduleOff));
    expect(screen.getByText(/Spots programs that look up names over encrypted DNS/)).toBeTruthy();
    const sw = screen.getByRole("switch");
    expect(sw.getAttribute("aria-checked")).toBe("false");
    expect(screen.getByText(/restarts scribed; the OS asks for an administrator/)).toBeTruthy();
    await fireEvent.click(sw);
    expect(actions.setModule).toHaveBeenCalledWith("encdns", true);
  });

  it("that are off show dimmed in the navigation, without a number key", () => {
    draw(as(moduleOff));
    const nav = screen.getByRole("navigation");
    const off = within(nav).getByText("EncDNS").closest("button")!;
    expect(off.classList.contains("off")).toBe(true);
    expect(within(off).getByText("off")).toBeTruthy();
  });
});

describe("Hosts from Programs", () => {
  it("shows the program filter by the title, removed with its close icon", async () => {
    const { actions } = draw(as(hostsProgram));
    const title = screen.getByRole("heading", { level: 2 });
    expect(within(title).getByText("program: curl")).toBeTruthy();
    await fireEvent.click(within(title).getByLabelText("Show every program's hosts"));
    expect(actions.clearProcess).toHaveBeenCalled();
  });
});

describe("Settings", () => {
  it("sets the text size, kept for the next start", async () => {
    draw(as(settings));
    const sizes = screen.getByRole("radiogroup", { name: "Text size" });
    await fireEvent.click(within(sizes).getByText("125%"));
    expect(prefs.scale).toBe(125);
    expect(document.documentElement.dataset.scale).toBe("125");
    expect(JSON.parse(localStorage.getItem("scribe.prefs")!).scale).toBe(125);
  });

  it("says what can be changed here and opens the editor with Edit", async () => {
    const { actions } = draw(as(settings));
    expect(screen.getByText(/Changed only in the file itself, with scribed stopped/)).toBeTruthy();
    await fireEvent.click(screen.getByText("Edit"));
    expect(actions.editConfig).toHaveBeenCalled();
  });

  it("edits in place: nothing to save until a change passes scribed's check", async () => {
    const { actions } = draw(as(settingsEdit));
    const area = screen.getByLabelText("scribe.toml") as HTMLTextAreaElement;
    expect(area.value).toContain('mode = "caution"');
    expect(screen.getByText("no changes yet")).toBeTruthy();
    expect((screen.getByText("Save…") as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.click(screen.getByText("Cancel"));
    expect(actions.cancelConfig).toHaveBeenCalled();
  });

  it("saves a change that passed", async () => {
    const { actions } = draw(as(settingsOk));
    expect(screen.getByText(/ok — applies at once: mode/)).toBeTruthy();
    const save = screen.getByText("Save…") as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    await fireEvent.click(save);
    expect(actions.saveConfig).toHaveBeenCalled();
  });

  it("shows a broken change's problems where they are", () => {
    draw(as(settingsBad));
    const problems = screen.getByLabelText("Problems");
    expect(within(problems).getByText(/line 6, column 9: unclosed table/)).toBeTruthy();
    expect((screen.getByText("Save…") as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("the host drawer", () => {
  it("expands and narrows, kept for the next start", async () => {
    draw(as(drawer));
    const aside = screen.getByRole("complementary");
    expect(aside.classList.contains("dw-340")).toBe(true);
    await fireEvent.click(screen.getByLabelText("Expand the details"));
    expect(aside.classList.contains("wide")).toBe(true);
    expect(JSON.parse(localStorage.getItem("scribe.prefs")!).wide).toBe(true);
    await fireEvent.click(screen.getByLabelText("Narrow the details"));
    expect(aside.classList.contains("wide")).toBe(false);
  });

  it("takes its width in steps, within limits", () => {
    setDrawer(5000);
    expect(prefs.drawer).toBe(1000);
    setDrawer(10);
    expect(prefs.drawer).toBe(280);
    setDrawer(431);
    expect(prefs.drawer).toBe(440);
  });
});

describe("Programs", () => {
  it("open a program's trend under its row from the icon next to it", async () => {
    draw(as(programs));
    const open = screen.getAllByLabelText(/^Open the trend of /)[0];
    await fireEvent.click(open);
    expect(screen.getAllByLabelText(/^Close the trend of /).length).toBe(1);
    expect(document.querySelector("tr.trendrow")).toBeTruthy();
    expect(document.querySelector("[style]")).toBeNull();
  });
});
