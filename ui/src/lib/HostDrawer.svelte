<script lang="ts">
  // A host's details beside the list (ui-spec 5 *Hosts*: list, side drawer): counters, chart,
  // programs, its alerts. The buttons send the keys they stand for (b, B, w, Esc).
  import Chart from "./Chart.svelte";
  import type { HostDetail } from "./types";

  let { d, onkey }: { d: HostDetail; onkey: (k: string) => void } = $props();
  const press = (e: MouseEvent, k: string) => {
    e.preventDefault();
    onkey(k);
  };
</script>

<aside class="drawer" aria-label="Host {d.name}">
  <div class="dhead">
    <h3 title={d.name}>{d.name}</h3>
    <button type="button" tabindex="-1" aria-label="Close" onmousedown={(e) => e.preventDefault()} onclick={(e) => press(e, "Escape")}>✕</button>
  </div>
  <p>
    {#if !d.found}<span class="pill p-mut">not in the loaded list</span>{:else if d.on_list}<span class="pill p-ok">on baseline</span>{:else}<span class="pill p-warn">new</span>{/if}
    {#if d.unresolved}<span class="pill p-mut">unresolved</span>{/if}
    <span class="pill {d.security.includes('plain') ? 'p-err' : 'p-mut'}">{d.security}</span>
  </p>
  <dl class="facts">
    <dt>Connections</dt><dd>{d.conns}</dd>
    <dt>Requests</dt><dd>{d.requests}</dd>
    <dt>Sent</dt><dd>{d.sent}</dd>
    <dt>First seen</dt><dd>{d.first_seen}</dd>
    <dt>Last seen</dt><dd>{d.last_seen}</dd>
  </dl>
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
    <ul class="mono plain">{#each d.programs as p (p)}<li title={p}>{p}</li>{/each}</ul>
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
  </div>
  <p class="foot">{d.hint}</p>
</aside>
