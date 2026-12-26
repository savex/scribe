<script lang="ts">
  // A host's details beside the list (ui-spec 5 *Hosts*: list, side drawer): counters, chart,
  // programs, its alerts. The buttons send the keys they stand for (b, B, w, Esc).
  import Chart from "./Chart.svelte";
  import ProgramPaths from "./ProgramPaths.svelte";
  import { dragDrawer, prefs, setDrawer, setWide } from "./prefs.svelte";
  import { HOST } from "./about";
  import { tip } from "./tip";
  import type { HostDetail } from "./types";

  // `docked`: beside the host list (the desktop), where it can be widened by its left edge or
  // expanded over most of the page; both are kept across restarts.
  let { d, onkey, onkeep, docked = false }: { d: HostDetail; onkey: (k: string) => void; onkeep?: () => void; docked?: boolean } = $props();
  const press = (e: MouseEvent, k: string) => {
    e.preventDefault();
    onkey(k);
  };
</script>

<aside class="drawer {docked && !prefs.wide ? `dw-${prefs.drawer}` : ''}" class:wide={docked && prefs.wide} aria-label="Host {d.name}">
  {#if docked}
    <span class="dgrip" role="separator" aria-orientation="vertical" aria-label="Drag to resize the details"
      onpointerdown={dragDrawer} ondblclick={() => setDrawer(340)}></span>
  {/if}
  <div class="dhead">
    <h3 title={d.name}>{d.name}</h3>
    <span class="dbuttons">
      {#if docked}
        <button type="button" tabindex="-1" aria-pressed={prefs.wide}
          aria-label={prefs.wide ? "Narrow the details" : "Expand the details"} title={prefs.wide ? "Narrow" : "Expand"}
          onmousedown={(e) => e.preventDefault()} onclick={() => setWide(!prefs.wide)}>{prefs.wide ? "⇥" : "⇤"}</button>
      {/if}
      <button type="button" tabindex="-1" aria-label="Close" onmousedown={(e) => e.preventDefault()} onclick={(e) => press(e, "Escape")}>✕</button>
    </span>
  </div>
  <p>
    {#if !d.found}<span class="pill p-mut">not in the loaded list</span>{:else if d.on_list}<span class="pill p-ok">on baseline</span>{:else}<span class="pill p-warn">new</span>{/if}
    {#if d.unresolved}<span class="pill p-mut">unresolved</span>{/if}
    <span class="pill {d.security.includes('plain') ? 'p-err' : 'p-mut'}">{d.security}</span>
  </p>
  <dl class="facts">
    <dt><span {...tip(HOST["Connections"], "Connections")}>Connections</span></dt><dd>{d.conns}</dd>
    <dt><span {...tip(HOST["Requests"], "Requests")}>Requests</span></dt><dd>{d.requests}</dd>
    <dt><span {...tip(HOST["Sent"], "Sent")}>Sent</span></dt><dd>{d.sent}</dd>
    <dt><span {...tip(HOST["First seen"], "First seen")}>First seen</span></dt><dd>{d.first_seen}</dd>
    <dt><span {...tip(HOST["Last seen"], "Last seen")}>Last seen</span></dt><dd>{d.last_seen}</dd>
  </dl>
  {#if d.types.length > 0}
    <p class="types" aria-label="Types">{#each d.types as t (t)}<span class="pill p-mut">{t}</span>{/each}</p>
  {/if}
  <div class="card">
    <h3>Connections per hour</h3>
    {#if d.chart}
      <Chart chart={d.chart} label="Connections per hour to {d.name}" />
    {:else}
      <p class="c-mut">loading…</p>
    {/if}
  </div>
  {#if d.programs.length > 0}
    <h4>Programs</h4>
    {#key d.name}<ProgramPaths programs={d.programs} />{/key}
  {/if}
  {#if d.alerts.length > 0}
    <h4>Alerts</h4>
    <ul class="plain">{#each d.alerts as a (a.id)}<li>{a.acknowledged ? "✓ " : ""}{a.reason} · {a.when}</li>{/each}</ul>
  {/if}
  <div class="actions">
    {#if d.on_list}
      <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={(e) => press(e, "B")}>Remove from baseline <kbd>B</kbd></button>
    {:else}
      <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={(e) => press(e, "b")}>Add to baseline <kbd>b</kbd></button>
    {/if}
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={(e) => press(e, "w")}>Chart window <kbd>w</kbd></button>
    {#if d.can_keep && onkeep}
      <button type="button" tabindex="-1" aria-pressed={d.kept !== null} disabled={d.kept?.id === 0} onmousedown={(e) => e.preventDefault()} onclick={onkeep}
        title={d.kept?.id === 0 ? "Kept by a rule in scribe.toml" : d.kept ? "Click to stop keeping it" : "Keep this host's connections when older history is deleted"}>{d.kept ? `✓ History kept ${d.kept.time}` : "Keep history"}</button>
    {/if}
  </div>
  <p class="foot">{d.hint}</p>
</aside>
