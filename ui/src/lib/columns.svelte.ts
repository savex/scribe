// Column widths of the Hosts, Alerts and Programs tables: fixed (the table lays out by them, not
// by what the rows hold, so updates don't move the columns) and resizable by dragging a header's
// right edge; a double click there gives the column its default back. Kept in the web view's
// storage, per table and column.

const KEY = "scribe.columns";
/** The narrowest a column gets. */
export const MIN = 40;
/** The mark column before the others. */
export const MARK = 24;

const DEFAULTS: Record<string, number> = {
  name: 215,
  type: 124,
  conns: 76,
  sent: 70,
  last: 66,
  security: 84,
  trend: 145,
  flags: 90,
  program: 240,
  hosts: 70,
  new: 110,
  "alerts.when": 130,
  "alerts.host": 240,
  "alerts.reason": 130,
};

function load(): Record<string, Record<string, number>> {
  try {
    const saved = JSON.parse(globalThis.localStorage?.getItem(KEY) ?? "{}");
    return saved && typeof saved === "object" ? saved : {};
  } catch {
    return {};
  }
}

const widths: Record<string, Record<string, number>> = $state(load());

function save() {
  try {
    globalThis.localStorage?.setItem(KEY, JSON.stringify(widths));
  } catch {
    // Storage full or off: the widths last until the app closes.
  }
}

/** Column `id`'s width in `table`, in pixels. */
export function width(table: string, id: string): number {
  return widths[table]?.[id] ?? DEFAULTS[`${table}.${id}`] ?? DEFAULTS[id] ?? 110;
}

/** A press on a header's grip: the column follows the pointer until it is let go. */
export function resize(e: PointerEvent, table: string, id: string) {
  e.preventDefault();
  e.stopPropagation();
  const grip = e.currentTarget as HTMLElement;
  const start = e.clientX;
  const from = width(table, id);
  grip.setPointerCapture?.(e.pointerId);
  const move = (m: PointerEvent) => {
    (widths[table] ??= {})[id] = Math.max(MIN, Math.round(from + m.clientX - start));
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

/** A double click on a grip: the column's default width again. */
export function reset(table: string, id: string) {
  if (widths[table]) {
    delete widths[table][id];
    save();
  }
}
