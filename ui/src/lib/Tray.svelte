<script lang="ts">
  // The tray / menu-bar popover (ui-spec 4 *Tray*, the mockup's): run state, mode, connections,
  // open alerts, the newest one, Open scribe and Pause 1 h / Wake up (an administrator's call).
  import type { Tray } from "./types";

  let { tray, onopen, oncontrol }: { tray: Tray; onopen: () => void; oncontrol: (name: string) => void } = $props();
  const pill = (s: Tray["state"]) => (s === "recording" ? "p-ok" : s === "hibernating" ? "p-acc" : s === "degraded" ? "p-warn" : "p-err");
  const keep = (e: MouseEvent) => e.preventDefault();
</script>

<section class="tray" aria-label="scribe">
  <div class="hd"><b>scribe</b><span class="pill {pill(tray.state)}">{tray.label}</span></div>
  {#if tray.detail}
    <p class="c-sec">{tray.detail}</p>
  {:else}
    <div class="row"><span>Mode</span><span class="mode-{tray.mode}">{tray.mode}</span></div>
    <div class="row"><span>Connections</span><span>{tray.connections}</span></div>
    <div class="row"><span>Open alerts</span><span class:c-err={tray.open_alerts > 0}>{tray.open_alerts}</span></div>
    {#if tray.latest}
      <p class="latest">Latest: <b>{tray.latest[0]}</b> <span class="pill {tray.latest[1] === 'plaintext' || tray.latest[1] === 'raw_ip' ? 'p-err' : 'p-warn'}">{tray.latest[1]}</span></p>
    {/if}
  {/if}
  <div class="buttons">
    <button type="button" onmousedown={keep} onclick={onopen}>Open scribe</button>
    {#if !tray.detail}
      {#if tray.hibernating}
        <button type="button" onmousedown={keep} onclick={() => oncontrol("wakeup")}>Wake up</button>
      {:else}
        <button type="button" onmousedown={keep} onclick={() => oncontrol("pause_hour")}>Pause 1 h</button>
      {/if}
    {/if}
  </div>
</section>
