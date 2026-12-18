// Keys go to `scribe-ui-core` as the web view names them (KeyboardEvent.key); the Rust side
// (`scribe_ui_desktop::key_from_dom`) decides what they do, as `scribe tui` does.

const NAMED = new Set([
  "Enter",
  "Escape",
  "ArrowUp",
  "ArrowDown",
  "PageUp",
  "PageDown",
  "Home",
  "End",
  "Backspace",
  "F1",
]);

/** The key to send for `e`, or null when it's not a scribe key (shortcuts with Ctrl, Cmd or Alt
 * stay the system's). */
export function scribeKey(e: Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "altKey" | "isComposing">): string | null {
  if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return null;
  if (NAMED.has(e.key)) return e.key;
  // One character (a code point, so é counts as one).
  return [...e.key].length === 1 ? e.key : null;
}
