// The app's own Tauri commands and its one event; nothing else is allowed by the capability
// (ui/src-tauri/capabilities/main.json). The web view never sees scribed's socket.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { AppInfo, Screen } from "./types";

export const screen = () => invoke<Screen>("screen");
export const key = (name: string) => invoke<Screen>("key", { name });
export const clickRow = (index: number) => invoke<Screen>("click_row", { index });
export const setRows = (rows: number) => invoke<Screen>("set_rows", { rows });
/** A click on a sortable column header, with the column's sort value. */
export const sort = (value: string) => invoke<Screen>("sort", { value });
/** A filter button above a list, by its id: hosts:new, alerts:open, programs:active, … */
export const filter = (id: string) => invoke<Screen>("filter", { id });
/** A Settings or tray button: pause_hour, wakeup, reset_counters, reset_caches, reload_config. */
export const control = (name: string) => invoke<Screen>("control", { name });
/** The Settings choice of capture adapters by name; empty: every connected one. */
export const setInterfaces = (names: string[]) => invoke<Screen>("set_interfaces", { names });
export const appInfo = () => invoke<AppInfo>("app_info");
export const setAutostart = (on: boolean) => invoke<AppInfo>("set_autostart", { on });
/** The tray popover's Open scribe. */
export const showMain = () => invoke<void>("show_main");
/** Asks for a file in the save dialog (opened by the app, not the web view) and exports to it. */
export const exportData = () => invoke<Screen>("export");

/** Screens pushed by the app: data at the refresh interval, messages, countdowns, new alerts. */
export const onScreen = (draw: (s: Screen) => void): Promise<UnlistenFn> =>
  listen<Screen>("screen", (e) => draw(e.payload));
