// The app's own Tauri commands and its one event; nothing else is allowed by the capability
// (ui/src-tauri/capabilities/main.json). The web view never sees scribed's socket.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { Screen } from "./types";

export const screen = () => invoke<Screen>("screen");
export const key = (name: string) => invoke<Screen>("key", { name });
export const clickRow = (index: number) => invoke<Screen>("click_row", { index });
export const setRows = (rows: number) => invoke<Screen>("set_rows", { rows });
/** Asks for a file in the save dialog (opened by the app, not the web view) and exports to it. */
export const exportData = () => invoke<Screen>("export");

/** Screens pushed by the app: data at the refresh interval, messages, countdowns, new alerts. */
export const onScreen = (draw: (s: Screen) => void): Promise<UnlistenFn> =>
  listen<Screen>("screen", (e) => draw(e.payload));
