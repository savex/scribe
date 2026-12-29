// The app's own Tauri commands and its one event; nothing else is allowed by the capability
// (ui/src-tauri/capabilities/main.json). The web view never sees scribed's socket.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { AppInfo, RecordFilter, Screen } from "./types";

export const screen = () => invoke<Screen>("screen");
export const key = (name: string) => invoke<Screen>("key", { name });
export const clickRow = (index: number) => invoke<Screen>("click_row", { index });
export const setRows = (rows: number) => invoke<Screen>("set_rows", { rows });
/** The host list scrolled so that row `first` is on top. */
export const scrollHosts = (first: number) => invoke<Screen>("scroll_hosts", { first });
/** The circle in front of an alert: marks it or takes the mark away. */
export const markAlert = (id: number) => invoke<Screen>("mark_alert", { id });
/** A click on a sortable column header, with the column's sort value. */
export const sort = (value: string) => invoke<Screen>("sort", { value });
/** A filter button above a list, by its id: hosts:new, alerts:open, programs:active, … */
export const filter = (id: string) => invoke<Screen>("filter", { id });
/** A Settings or tray button: pause_hour, wakeup, reset_counters, reset_caches, reload_config. */
export const control = (name: string) => invoke<Screen>("control", { name });
/** The Settings choice of capture adapters by name; empty: every connected one. */
export const setInterfaces = (names: string[]) => invoke<Screen>("set_interfaces", { names });
/** The cleanup of the history or of alerts: count what is older (seconds), delete what was counted, or leave it. */
export const previewCleanup = (alerts: boolean, olderThanS: number, includeKept: boolean) => invoke<Screen>("preview_cleanup", { alerts, olderThanS, includeKept });
export const cleanUp = () => invoke<Screen>("clean_up");
export const cancelCleanup = () => invoke<Screen>("cancel_cleanup");
/** Settings' keep rules; forS 0 keeps for good. */
export const addKeepRule = (filter: RecordFilter, forS: number) => invoke<Screen>("add_keep_rule", { filter, forS });
export const removeKeepRule = (id: number) => invoke<Screen>("remove_keep_rule", { id });
/** Keep history of the open host or the selected program: on, or off again. */
export const keepHistory = () => invoke<Screen>("keep_history");
/** Settings' config editor: open, the text typed (scribed checks it), cancel, save (OS prompt). */
export const editConfig = () => invoke<Screen>("edit_config");
export const configText = (text: string) => invoke<Screen>("config_text", { text });
export const cancelConfigEdit = () => invoke<Screen>("cancel_config_edit");
export const saveConfig = () => invoke<Screen>("save_config");
/** A module's on/off switch (the OS prompt; scribed restarts). */
export const setModule = (id: string, on: boolean) => invoke<Screen>("set_module", { id, on });
/** A click on the index-th page of the navigation (pages past the tenth have no number key). */
export const openTab = (index: number) => invoke<Screen>("open_tab", { index });
/** The × next to the host list's search and program filter. */
export const clearSearch = () => invoke<Screen>("clear_search");
export const clearProcess = () => invoke<Screen>("clear_process");
export const appInfo = () => invoke<AppInfo>("app_info");
export const setAutostart = (on: boolean) => invoke<AppInfo>("set_autostart", { on });
/** The tray popover's Open scribe. */
export const showMain = () => invoke<void>("show_main");
/** Asks for a file in the save dialog (opened by the app, not the web view) and exports to it. */
export const exportData = () => invoke<Screen>("export");

/** Screens pushed by the app: data at the refresh interval, messages, countdowns, new alerts.
 * Only to a window that is showing, by its label; one that opens gets the current screen first. */
export const onScreen = (window: "main" | "tray", draw: (s: Screen) => void): Promise<UnlistenFn> =>
  listen<Screen>("screen", (e) => draw(e.payload), { target: window });
