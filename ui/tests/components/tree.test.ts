// The live view of phase 16 step 5c (ui-spec 2.6 tier B) drawn from view models scribe-ui-core
// made (ui/tests/mocks/view-models/, written by the crates/ui-desktop `fixture` test): a
// program's hosts listed under it on Programs, and hosts folded by domain.
import { describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/svelte";
import Window from "../../src/lib/Window.svelte";
import { mockActions } from "./actions";
import type { Screen } from "../../src/lib/types";
import programsTree from "../mocks/view-models/programs-tree.json";
import hostsDomains from "../mocks/view-models/hosts-domains.json";
import hosts from "../mocks/view-models/hosts.json";

const as = (v: unknown) => v as Screen;

function draw(s: Screen) {
  const handlers = {
    actions: mockActions(),
    onkey: vi.fn(),
    onfilter: vi.fn(),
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

describe("program tree", () => {
  it("lists an open program's hosts under it, the cursor on the first", () => {
    draw(as(programsTree));
    const table = within(screen.getByRole("region", { name: "Programs" })).getByRole("table");
    const rows = [...table.querySelectorAll("tbody tr")];
    const names = rows.map((r) => r.querySelectorAll("td")[1].textContent?.replace(/[▸▾]/g, "").trim());
    expect(names).toEqual(["curl", "agent", "example.exe", "firefox", "api.example.com", "docs.example.com", "apt"]);
    const api = rows[4];
    expect(api.classList.contains("tree")).toBe(true);
    expect(api.classList.contains("sel")).toBe(true);
    expect((within(rows[3] as HTMLElement).getByRole("button", { name: "Close the hosts of firefox" })).getAttribute("aria-expanded")).toBe("true");
    expect((within(rows[0] as HTMLElement).getByRole("button", { name: "Open the hosts of curl" })).getAttribute("aria-expanded")).toBe("false");
  });

  it("a click on a row sends its row on the page, a host under a program included", async () => {
    const h = draw(as(programsTree));
    const table = within(screen.getByRole("region", { name: "Programs" })).getByRole("table");
    await fireEvent.click(within(table).getByText("docs.example.com"));
    expect(h.onrow).toHaveBeenCalledWith(5);
    await fireEvent.click(within(table).getByText("apt"));
    expect(h.onrow).toHaveBeenLastCalledWith(6);
  });

  it("▸ selects a program and opens its hosts; ▾ closes them", async () => {
    const h = draw(as(programsTree));
    await fireEvent.click(screen.getByRole("button", { name: "Open the hosts of curl" }));
    expect(h.onrow).toHaveBeenCalledWith(0);
    expect(h.onkey).toHaveBeenCalledWith("ArrowRight");
    h.onrow.mockClear();
    await fireEvent.click(screen.getByRole("button", { name: "Close the hosts of firefox" }));
    expect(h.onrow).toHaveBeenCalledWith(3);
    expect(h.onkey).toHaveBeenLastCalledWith("ArrowLeft");
  });
});

describe("hosts by domain", () => {
  it("shows a domain with its host count and its hosts under it", () => {
    draw(as(hostsDomains));
    const page = screen.getByRole("region", { name: "Hosts" });
    expect(within(page).getByRole("button", { name: "By domain" }).getAttribute("aria-pressed")).toBe("true");
    const table = within(page).getByRole("table");
    const group = within(table).getByText("example.com").closest("tr")!;
    expect(within(group).getByText("3 hosts")).toBeTruthy();
    expect((within(group).getByRole("button", { name: "Close example.com" })).getAttribute("aria-expanded")).toBe("true");
    const member = within(table).getByText("docs.example.com").closest("td")!;
    expect(member.classList.contains("member")).toBe(true);
    const lone = within(table).getByText("198.51.100.7").closest("td")!;
    expect(lone.classList.contains("member")).toBe(false);
    expect(within(page).getByText(/by domain \(g: back to single hosts\)/)).toBeTruthy();
  });

  it("the By domain button turns the grouping off, and on again from the plain list", async () => {
    let h = draw(as(hostsDomains));
    await fireEvent.click(screen.getByRole("button", { name: "By domain" }));
    expect(h.onfilter).toHaveBeenCalledWith("hosts:hosts");
    cleanup();
    h = draw(as(hosts));
    await fireEvent.click(screen.getByRole("button", { name: "By domain" }));
    expect(h.onfilter).toHaveBeenCalledWith("hosts:domains");
  });

  it("▾ on the selected domain closes it without a row click (that would be Enter)", async () => {
    const h = draw(as(hostsDomains));
    await fireEvent.click(screen.getByRole("button", { name: "Close example.com" }));
    expect(h.onrow).not.toHaveBeenCalled();
    expect(h.onkey).toHaveBeenCalledWith("ArrowLeft");
  });
});
