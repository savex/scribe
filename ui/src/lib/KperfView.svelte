<script lang="ts">
  // kperf's page (phase 16 step 6): the summary and the eight sections on the left, the
  // selected one's live view beside them, then the captures. scribe-ui-core decides what is
  // followed and what every cell says; a click selects a row (as j k do), keys do the rest.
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
        <h3>{page.panel.title}{#if page.panel.at}<span class="c-mut at">{page.panel.at}</span>{/if}</h3>
        <p class="c-mut how">{page.panel.how}</p>
        {#if page.panel.summary}
          <table class="counters">
            <tbody>
              {#each page.sections.slice(1) as s (s.id)}
                <tr>
                  <td class:c-mut={s.tag === "off"}>{s.label}</td>
                  <td>
                    {#if s.counters.length === 0}<span class="c-mut">off</span>{/if}
                    {#each s.counters as c (c.label)}
                      <span class="counter" class:c-mut={c.missing}>{c.label} <b>{c.value}</b></span>
                    {/each}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else if page.panel.rows.length > 0}
          <table class="series">
            <thead><tr><th>Metric</th><th>Labels</th><th class="num">Now</th><th>Trend</th></tr></thead>
            <tbody>
              {#each page.panel.rows as r (r.metric + " " + r.labels)}
                <tr><td class="mono">{r.metric}</td><td class="mono c-mut">{r.labels}</td><td class="num">{r.value}</td><td class="trend c-acc">{r.trend}</td></tr>
              {/each}
            </tbody>
          </table>
        {/if}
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
  .split { display: grid; grid-template-columns: 190px 1fr; gap: 12px; align-items: start; }
  .sections { list-style: none; margin: 0; }
  .sections .sel { background: var(--accent-bg); }
  .panel h3 { display: flex; justify-content: space-between; margin: 0 0 2px; }
  .at { font-weight: 400; font-size: calc(12px * var(--scale)); }
  .how, .facts { font-size: calc(12px * var(--scale)); margin: 0 0 8px; }
  .counter { margin-right: 14px; white-space: nowrap; }
  .note { font-size: calc(12px * var(--scale)); margin: 6px 0 0; }
</style>
