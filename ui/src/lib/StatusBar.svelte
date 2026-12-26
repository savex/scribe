<script lang="ts">
  // Switch countdowns (with a 3 s meter each), else the message, else critical metrics; the
  // connection on the right (ui-spec 2.1, 2.2).
  import type { StatusBar } from "./types";

  let { bar, onkey }: { bar: StatusBar; onkey: (key: string) => void } = $props();
  const COUNTDOWN_MS = 3000;
</script>

<div class="status tone-{bar.tone}" role="status" aria-live="polite">
  <span class="msg">
    {#if bar.confirm}
      {bar.text}
    {:else if bar.pending.length > 0}
      {#each bar.pending as p (p.key)}
        <span class="cd" data-switch={p.key}>
          {p.label} {p.from} → <b>{p.to}</b> in {Math.ceil(p.ms_left / 1000)} s
          <progress max={COUNTDOWN_MS} value={COUNTDOWN_MS - p.ms_left}></progress>
        </span>
      {/each}
    {:else}
      {bar.text}
    {/if}
  </span>
  {#if bar.confirm && bar.choice}
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Escape")}>Cancel esc</button>
  {:else if bar.confirm}
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Enter")}>Yes ⏎</button>
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Escape")}>No esc</button>
  {:else if bar.pending.length > 0}
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Enter")}>Apply now ⏎</button>
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Escape")}>Cancel esc</button>
  {/if}
  <span class="conn" class:down={!bar.connected}>{bar.connection}</span>
</div>
