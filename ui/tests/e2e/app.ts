// The app as the front end sees it, mocked in the page: the Tauri IPC (`window.__TAURI_INTERNALS__`)
// answers the app's commands from view-model fixtures, records every call, and follows a script
// of steps (a command and its argument → the next fixture), so a flow test presses keys and sees
// the screens scribe-ui-core made for them. Screens the app would push (data redraws) go in
// through the `screen` event with `push`.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Page } from "@playwright/test";

const FIXTURES = fileURLToPath(new URL("../mocks/view-models/", import.meta.url));

/** A view-model fixture by name (`hosts`, `alerts-acked`, …). */
export function fixture(name: string): unknown {
  return JSON.parse(readFileSync(`${FIXTURES}${name}.json`, "utf8"));
}

/** One step of a flow: when the app sends `call` (`key:m`, `click_row:6`), show `then`. */
export interface Step {
  call: string;
  then: string;
}

/** A call the front end made: `key:m`, `click_row:3`, `sort:connections`, `screen`. */
export type Call = string;

/** Opens `path` (index.html or tray.html) showing fixture `start`; `steps` are followed in order. */
export async function open(page: Page, start: string, steps: Step[] = [], path = "/"): Promise<void> {
  const names = new Set([start, ...steps.map((s) => s.then)]);
  const screens = Object.fromEntries([...names].map((n) => [n, fixture(n)]));
  await page.addInitScript(
    ({ start, steps, screens }) => {
      type Cb = (payload: unknown) => void;
      const callbacks = new Map<number, Cb>();
      const listeners = new Map<string, number[]>();
      let next = 1;
      let current = start;
      const calls: string[] = [];
      const pending = [...steps];
      const arg = (args: Record<string, unknown> | undefined) => {
        if (!args) return "";
        // `set_module:encdns true`; the config editor's text is left out (`config_text:`).
        if (args.id !== undefined && args.on !== undefined) return `${String(args.id)} ${String(args.on)}`;
        const v = args.name ?? args.index ?? args.value ?? args.rows ?? args.first ?? args.id ?? args.on;
        return v === undefined ? "" : String(v);
      };
      const w = window as unknown as Record<string, unknown>;
      w.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
      w.__TAURI_INTERNALS__ = {
        transformCallback(cb: Cb) {
          const id = next++;
          callbacks.set(id, cb);
          return id;
        },
        unregisterCallback(id: number) {
          callbacks.delete(id);
        },
        convertFileSrc: (p: string) => p,
        async invoke(cmd: string, args?: Record<string, unknown>) {
          if (cmd === "plugin:event|listen") {
            const event = String(args?.event);
            listeners.set(event, [...(listeners.get(event) ?? []), Number(args?.handler)]);
            return Number(args?.handler);
          }
          if (cmd.startsWith("plugin:")) return null;
          if (cmd === "app_info" || cmd === "set_autostart") {
            return { version: "0.0.0-test", autostart: cmd === "set_autostart" ? Boolean(args?.on) : false };
          }
          if (cmd === "show_main") return null;
          const call = cmd === "screen" ? "screen" : `${cmd}:${arg(args)}`;
          calls.push(call);
          if (pending.length > 0 && pending[0].call === call) current = pending.shift()!.then;
          // A host list with all its rows (`page.all`): answers with the ones scrolled to.
          const shown = screens[current] as { page: { all?: unknown[]; first: number; rows: unknown[] } };
          if (cmd === "scroll_hosts" && shown.page.all) {
            const { all, rows } = shown.page;
            const first = Math.min(Number(args?.first), all.length - rows.length);
            screens[current] = { ...shown, page: { ...shown.page, first, rows: all.slice(first, first + rows.length) } };
          }
          return screens[current];
        },
      };
      w.__mock = {
        calls,
        push(name: string, screen: unknown) {
          screens[name] = screen;
          current = name;
          for (const id of listeners.get("screen") ?? []) callbacks.get(id)?.({ event: "screen", id, payload: screen });
        },
      };
    },
    { start, steps, screens },
  );
  await page.goto(path);
}

/** The calls the front end made so far, `screen` (the first read) left out. */
export async function calls(page: Page): Promise<Call[]> {
  const all = await page.evaluate(() => (window as unknown as { __mock: { calls: string[] } }).__mock.calls);
  return all.filter((c) => c !== "screen" && !c.startsWith("set_rows:"));
}

/** Pushes fixture `name` as the app would (the `screen` event). */
export async function push(page: Page, name: string, screen: unknown = fixture(name)): Promise<void> {
  await page.evaluate(
    ([n, s]) => (window as unknown as { __mock: { push(n: string, s: unknown): void } }).__mock.push(n as string, s),
    [name, screen] as const,
  );
}
