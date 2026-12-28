// Keys go to `scribe-ui-core` as the web view names them (KeyboardEvent.key); the Rust side
// (`scribe_ui_desktop::key_from_dom`) decides what they do, as `scribe tui` does.

const NAMED = new Set([
  "Enter",
  "Escape",
  "ArrowUp",
  "ArrowDown",
  "ArrowRight",
  "ArrowLeft",
  "PageUp",
  "PageDown",
  "Home",
  "End",
  "Backspace",
  "F1",
]);

/** Alt (Option on a Mac) with these letters picks a mode: learn, caution, alert. */
const ALT_KEYS: Record<string, string> = { KeyL: "Alt+l", KeyC: "Alt+c", KeyA: "Alt+a" };

/** The key to send for `e`, or null when it's not a scribe key (shortcuts with Ctrl or Cmd
 * except undo, and Alt with anything but L C A, stay the system's). Alt is read from the key's place
 * (`KeyboardEvent.code`): on a Mac Option+L types ¬. */
export function scribeKey(
  e: Pick<KeyboardEvent, "key" | "code" | "ctrlKey" | "metaKey" | "altKey" | "shiftKey" | "isComposing">,
): string | null {
  if (e.isComposing) return null;
  // Undo, as everywhere (Ctrl+Z, Cmd+Z on a Mac): `u`.
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "z") return "u";
  if (e.ctrlKey || e.metaKey) return null;
  if (e.altKey) return ALT_KEYS[e.code] ?? null;
  if (NAMED.has(e.key)) return e.key;
  // One character (a code point, so é counts as one).
  return [...e.key].length === 1 ? e.key : null;
}

/** Whether `key` belongs to the control `t` that has the focus: typing in a field or a picker stays
 * there. A checkbox keeps only Space; after a click on it every other key is scribe's. */
export function keepsKey(t: HTMLElement | null, key: string): boolean {
  if (!t) return false;
  if (t.tagName === "INPUT" && ["checkbox", "radio"].includes((t as HTMLInputElement).type)) return key === " ";
  return ["TEXTAREA", "INPUT", "SELECT"].includes(t.tagName) || t.isContentEditable;
}
