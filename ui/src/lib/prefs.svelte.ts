// The desktop app's own look settings, kept in the web view's storage across restarts: the text
// size (Settings) and the host drawer's width and expanded state. Applied through attributes and
// classes, never inline styles (the CSP allows none): `<html data-scale>` picks a `--scale` in
// app.css, and the drawer takes one of the `dw-<px>` widths there.

const KEY = "scribe.prefs";

/** Text sizes offered, in percent. */
export const SCALES = [90, 100, 110, 125, 150] as const;
/** Drawer widths: from MIN to MAX in steps of STEP pixels (app.css has a class for each). */
export const DRAWER_MIN = 280;
export const DRAWER_MAX = 1000;
export const DRAWER_STEP = 20;
const DRAWER_DEFAULT = 340;

interface Prefs {
  scale: number;
  drawer: number;
  wide: boolean;
}

function load(): Prefs {
  const fallback: Prefs = { scale: 100, drawer: DRAWER_DEFAULT, wide: false };
  try {
    const saved = JSON.parse(globalThis.localStorage?.getItem(KEY) ?? "{}");
    return {
      scale: SCALES.includes(saved.scale) ? saved.scale : fallback.scale,
      drawer: snap(Number(saved.drawer) || fallback.drawer),
      wide: saved.wide === true,
    };
  } catch {
    return fallback;
  }
}

/** A width snapped to the drawer's steps and range. */
export function snap(px: number): number {
  const stepped = Math.round(px / DRAWER_STEP) * DRAWER_STEP;
  return Math.min(DRAWER_MAX, Math.max(DRAWER_MIN, stepped));
}

export const prefs: Prefs = $state(load());

function save() {
  try {
    globalThis.localStorage?.setItem(KEY, JSON.stringify(prefs));
  } catch {
    // Storage full or off: the choice lasts until the app closes.
  }
}

/** Puts the text size on the page. */
export function applyScale() {
  globalThis.document?.documentElement.setAttribute("data-scale", String(prefs.scale));
}

export function setScale(percent: number) {
  if (!SCALES.includes(percent as (typeof SCALES)[number])) return;
  prefs.scale = percent;
  applyScale();
  save();
}

export function setDrawer(px: number) {
  prefs.drawer = snap(px);
  save();
}

export function setWide(on: boolean) {
  prefs.wide = on;
  save();
}

/** A press on the drawer's left edge: the drawer follows the pointer until it is let go. */
export function dragDrawer(e: PointerEvent) {
  e.preventDefault();
  const grip = e.currentTarget as HTMLElement;
  const start = e.clientX;
  // As drawn: a small window or the expanded form shows another width than the kept one.
  const from = grip.parentElement?.getBoundingClientRect().width || prefs.drawer;
  grip.setPointerCapture?.(e.pointerId);
  const move = (m: PointerEvent) => {
    // The drawer is on the right: dragging left widens it.
    prefs.drawer = snap(from + (start - m.clientX));
    prefs.wide = false;
  };
  const up = () => {
    grip.removeEventListener("pointermove", move);
    grip.removeEventListener("pointerup", up);
    grip.removeEventListener("pointercancel", up);
    save();
  };
  grip.addEventListener("pointermove", move);
  grip.addEventListener("pointerup", up);
  grip.addEventListener("pointercancel", up);
}
