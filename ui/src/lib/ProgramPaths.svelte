<script lang="ts">
  // The programs of a host: a row per program with its name; a click opens the whole path under
  // it, wrapped, with a button that copies it. A host's only program is open from the start.
  import { programName } from "./path";

  let { programs }: { programs: string[] } = $props();
  /** What was opened or closed by hand; the others follow the default. */
  let chosen = $state<Record<string, boolean>>({});
  let copied = $state<string | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const isOpen = (path: string) => chosen[path] ?? programs.length === 1;
  // A line may break after a separator, so folder names stay whole where they fit.
  const parts = (path: string) => path.split(/(?<=[\\/])/);

  async function copy(path: string) {
    try {
      await navigator.clipboard.writeText(path);
    } catch {
      return; // refused by the web view: the path can still be selected
    }
    copied = path;
    clearTimeout(timer);
    timer = setTimeout(() => (copied = null), 1500);
  }
  $effect(() => () => clearTimeout(timer));
</script>

<ul class="plain programs" aria-label="Programs">
  {#each programs as p (p)}
    {@const open = isOpen(p)}
    <li>
      <button type="button" tabindex="-1" class="name" aria-expanded={open} onmousedown={(e) => e.preventDefault()}
        onclick={() => (chosen[p] = !open)}><span class="mark">{open ? "▾" : "▸"}</span><span class="text">{programName(p)}</span></button>
      {#if open}
        <div class="open">
          <span class="path mono">{#each parts(p) as part, i (i)}{part}<wbr />{/each}</span>
          <button type="button" tabindex="-1" class="copy" aria-label="Copy the path of {programName(p)}"
            onmousedown={(e) => e.preventDefault()} onclick={() => copy(p)}>{copied === p ? "Copied" : "Copy"}</button>
        </div>
      {/if}
    </li>
  {/each}
</ul>

<style>
  .name { display: flex; width: 100%; border: 0; padding: 2px 0; text-align: left; border-radius: 4px; }
  .mark { flex: none; width: 16px; color: var(--sec); }
  .text { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .open { display: flex; align-items: flex-start; gap: 8px; padding: 2px 0 6px 16px; }
  .path { flex: 1; min-width: 0; white-space: normal; overflow-wrap: anywhere; color: var(--sec); user-select: text; -webkit-user-select: text; cursor: text; }
  .copy { flex: none; padding: 0 8px; font-size: calc(11px * var(--scale)); }
</style>
