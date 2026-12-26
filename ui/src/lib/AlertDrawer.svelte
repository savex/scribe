<script lang="ts">
  // Everything known about the selected alert, beside the list (key D). It follows the selection.
  import { dragDrawer, prefs, setDrawer, setWide } from "./prefs.svelte";
  import type { AlertDetail, AlertFact } from "./types";

  let { d, onkey }: { d: AlertDetail; onkey: (k: string) => void } = $props();
  const keep = (e: MouseEvent) => e.preventDefault();
  // Times in this computer's zone; the UTC text stays in the title and in what Copy gives.
  const shown = (f: AlertFact) => (f.ts_ms === null ? f.value : new Date(f.ts_ms).toLocaleString());

  let copied = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;
  async function copy() {
    const lines = [`Reason: ${d.reason_title} (${d.reason})`, `State: ${d.state}`, ...d.facts.map((f) => `${f.label}: ${f.value}`)];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
    } catch {
      return; // refused by the web view: the text can still be selected
    }
    copied = true;
    clearTimeout(timer);
    timer = setTimeout(() => (copied = false), 1500);
  }
  $effect(() => () => clearTimeout(timer));
</script>

<aside class="drawer {prefs.wide ? '' : `dw-${prefs.drawer}`}" class:wide={prefs.wide} aria-label="Alert {d.id}">
  <span class="dgrip" role="separator" aria-orientation="vertical" aria-label="Drag to resize the details"
    onpointerdown={dragDrawer} ondblclick={() => setDrawer(340)}></span>
  <div class="dhead">
    <h3 title={d.title}>{d.title}</h3>
    <span class="dbuttons">
      <button type="button" tabindex="-1" onmousedown={keep} onclick={copy}>{copied ? "Copied" : "Copy"}</button>
      <button type="button" tabindex="-1" aria-pressed={prefs.wide}
        aria-label={prefs.wide ? "Narrow the details" : "Expand the details"} title={prefs.wide ? "Narrow" : "Expand"}
        onmousedown={keep} onclick={() => setWide(!prefs.wide)}>{prefs.wide ? "⇥" : "⇤"}</button>
      <button type="button" tabindex="-1" aria-label="Close" onmousedown={keep} onclick={() => onkey("Escape")}>✕</button>
    </span>
  </div>
  <p>
    <span class="pill {d.reason === 'plaintext' || d.reason === 'raw_ip' ? 'p-err' : 'p-warn'}">{d.reason}</span>
    <span class="pill {d.state === 'open' ? 'p-err' : 'p-mut'}">{d.state}</span>
  </p>
  <p class="why"><b>{d.reason_title}.</b> {d.reason_text}</p>
  <dl class="all">
    {#each d.facts as f (f.label)}
      <dt>{f.label}</dt>
      <dd class:mono={f.code} title={f.ts_ms === null ? undefined : f.value}>{shown(f)}</dd>
    {/each}
  </dl>
</aside>

<style>
  .why { display: block; }
  .all { margin: 0 0 12px; font-size: calc(13px * var(--scale)); }
  .all dt { color: var(--sec); margin-top: 8px; }
  .all dd { margin: 0; overflow-wrap: anywhere; user-select: text; -webkit-user-select: text; cursor: text; }
</style>
