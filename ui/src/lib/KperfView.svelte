<script lang="ts">
  // kperf's page (phase 16 step 6): the summary and the eight sections on the left, the
  // selected one's live view beside them, then the captures. scribe-ui-core decides what is
  // followed and what every cell says; a click selects a row (as j k do), keys do the rest.
  import KperfGroupCard from "./KperfGroupCard.svelte";
  import ModuleSwitch from "./ModuleSwitch.svelte";
  import type { Actions, KperfPage } from "./types";

  let { page, onrow, actions }: { page: KperfPage; onrow: (index: number) => void; actions: Actions } = $props();
  const tagPill = (tag: string) => (tag === "log" ? "p-ok" : tag === "live" ? "p-acc" : "p-mut");
</script>

<section class="page kperf" aria-label="Module kperf">
  <h2>
    kperf
    <span class="pill {page.failed ? 'p-err' : page.state === 'running' ? 'p-ok' : 'p-mut'}">{page.state}</span>
    {#if page.found}<span class="pill p-mut">v{page.version}</span>{/if}
    {#if page.capture}<span class="pill p-acc">● {page.capture}</span>{/if}
  </h2>
  {#if page.description}<p class="about">{page.description}</p>{/if}
  {#if page.built}<ModuleSwitch id="kperf" enabled={page.enabled} {actions} />{/if}
  {#if !page.found}
    <p class="empty">{page.hint}</p>
  {:else}
    <p class="facts c-mut">{page.facts}{#if page.failed} · <span class="c-err">{page.health}</span>{/if}</p>
    {#if page.conditions.length > 0}
      <div class="card">
        {#each page.conditions as c (c.id)}
          <div class="row"><span><b>{c.id}</b> {c.detail}</span><span class="c-mut">{c.since}</span></div>
        {/each}
      </div>
    {/if}
    <div class="split">
      <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
      <ul class="sections card" aria-label="Sections">
        {#each page.sections as s (s.id)}
          <li class="row click" class:sel={s.selected} aria-current={s.selected ? "true" : undefined}
            onclick={() => onrow(s.index)}>
            <span>{s.label}</span>
            {#if s.tag}<span class="pill {tagPill(s.tag)}">{s.tag}</span>{/if}
          </li>
        {/each}
      </ul>
      <div class="panel card" aria-label={page.panel.title}>
        <h3>{page.panel.title}<span class="c-mut at">{page.panel.at}{#if page.panel.loading}
          {@const l = page.panel.loading}
          <!-- The ring fills with the values that are in; it turns so a slow one is seen to wait. -->
          <svg class="ring" viewBox="0 0 20 20" role="progressbar" aria-label="Loading values" aria-valuemin="0" aria-valuemax="100"
            aria-valuenow={l.percent} aria-valuetext={l.text}>
            <title>{l.text}</title>
            <circle class="track" cx="10" cy="10" r="8" />
            <circle class="part" cx="10" cy="10" r="8" pathLength="100" stroke-dasharray="{Math.max(12, l.percent)} 100" />
          </svg>{/if}</span></h3>
        <p class="c-mut how">{page.panel.how}</p>
        <div class="groups" class:summary={page.panel.summary}>
          {#each page.panel.groups as g (g.id)}<KperfGroupCard group={g} />{/each}
        </div>
        {#if page.panel.empty}<p class="empty">{page.panel.empty}</p>{/if}
        {#each page.panel.notes as n (n)}<p class="note c-mut">{n}</p>{/each}
      </div>
    </div>
    {#if page.captures.length > 0}
      <div class="card">
        <h3>Captures</h3>
        <table aria-label="Captures">
          <thead><tr><th>Id</th><th>State</th><th>Sections</th><th>Step</th><th>Window</th><th>Started</th><th class="num">Rows</th></tr></thead>
          <tbody>
            {#each page.captures as c (c.id)}
              <tr class:c-acc={c.running}><td class="mono">{c.id}</td><td>{c.state}</td><td>{c.sections}</td><td>{c.step}</td><td>{c.window}</td><td>{c.started}</td><td class="num">{c.rows}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <p class="foot">{page.hint}</p>
  {/if}
</section>

<style>
  .split { display: grid; grid-template-columns: 190px minmax(0, 1fr); gap: 12px; align-items: start; }
  .sections { list-style: none; margin: 0; }
  .sections .sel { background: var(--accent-bg); }
  .panel h3 { display: flex; justify-content: space-between; margin: 0 0 2px; }
  .at { display: inline-flex; align-items: center; gap: 8px; min-height: calc(16px * var(--scale)); font-weight: 400; font-size: calc(12px * var(--scale)); }
  .how, .facts { font-size: calc(12px * var(--scale)); margin: 0 0 8px; }
  .groups { display: grid; gap: 10px; }
  /* The questions side by side where there is room for two. */
  .groups.summary { grid-template-columns: repeat(auto-fit, minmax(calc(300px * var(--scale)), 1fr)); }
  .ring { width: calc(15px * var(--scale)); height: calc(15px * var(--scale)); animation: turn 1.6s linear infinite; }
  .ring circle { fill: none; stroke-width: 3; }
  .ring .track { stroke: var(--border); }
  .ring .part { stroke: var(--accent); }
  @keyframes turn { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .ring { animation: none; } }
  .note { font-size: calc(12px * var(--scale)); margin: 6px 0 0; }
</style>
