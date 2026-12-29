<script lang="ts">
  // A cleanup of the history (Settings) or of alerts (Alerts) being prepared: how old, what
  // scribed counted, and the button that deletes exactly that.
  import type { Actions, CleanupView } from "./types";

  let { cleanup, readOnly = false, actions }: { cleanup: CleanupView; readOnly?: boolean; actions: Actions } = $props();
  const hold = (e: MouseEvent) => e.preventDefault();
  const DAY = 86_400;
  const AGES: [string, number][] = [
    ["1 day", DAY],
    ["3 days", 3 * DAY],
    ["7 days", 7 * DAY],
    ["30 days", 30 * DAY],
    ["90 days", 90 * DAY],
  ];
  // A changed choice is counted again; Delete always deletes what was counted.
  const count = (age: number, kept: boolean) => actions.previewCleanup(cleanup.alerts, age, kept);
</script>

<div class="cleanup" role="group" aria-label={cleanup.alerts ? "Clean up alerts" : "Clean up"}>
  <label>Delete {cleanup.alerts ? "alerts" : "connections"} older than
    <select value={cleanup.older_than_s} onchange={(e) => count(Number(e.currentTarget.value), cleanup.include_kept)}>
      {#each AGES as [label, s] (s)}<option value={s}>{label}</option>{/each}
    </select>
  </label>
  <label class="check">
    <input type="checkbox" checked={cleanup.include_kept} onchange={(e) => count(cleanup.older_than_s, e.currentTarget.checked)} /> Also what keep rules hold
  </label>
  <p class="note" aria-live="polite">{cleanup.text}</p>
  {#if cleanup.alerts}<p class="note">Open alerts go too. What you acknowledged or muted stays silent.</p>{/if}
  <div class="buttons">
    <button type="button" tabindex="-1" class="confirm" onmousedown={hold} disabled={!cleanup.any || readOnly}
      onclick={() => actions.cleanUp()}>Delete</button>
    <button type="button" tabindex="-1" onmousedown={hold} onclick={() => actions.cancelCleanup()}>Cancel</button>
  </div>
</div>
