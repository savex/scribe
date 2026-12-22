<script lang="ts">
  // A module's page (url, encdns, heartbeat): its state, health and the details it reports, as
  // the TUI shows them; the module's own lists come with phase 16 step 6.
  import ModuleSwitch from "./ModuleSwitch.svelte";
  import type { Actions, ModulePage } from "./types";

  let { page, actions }: { page: ModulePage; actions: Actions } = $props();
</script>

<section class="page" aria-label="Module {page.id}">
  <h2>
    {page.id}
    <span class="pill {page.failed ? 'p-err' : page.state === 'running' ? 'p-ok' : 'p-mut'}">{page.state}</span>
    {#if page.found}<span class="pill p-mut">v{page.version}</span>{/if}
  </h2>
  {#if !page.found}
    <p class="empty">{page.hint}</p>
  {:else}
    {#if page.description}<p class="about">{page.description}</p>{/if}
    <ModuleSwitch id={page.id} enabled={page.enabled} {actions} />
    <div class="card">
      <div class="row"><span>Health</span><span class:c-err={page.failed}>{page.health}</span></div>
      <div class="row"><span>Over its time budget</span><span>{page.over_budget}</span></div>
      <div class="row"><span>Dropped</span><span>{page.drops}</span></div>
    </div>
    {#if page.details.length > 0}
      <div class="card">
        <h3>Details</h3>
        <table>
          <tbody>
            {#each page.details as [k, v] (k)}
              <tr><td class="mono">{k}</td><td class="num">{v}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#if page.conditions.length > 0}
      <div class="card">
        <h3>Conditions</h3>
        {#each page.conditions as c (c.id)}
          <div class="row"><span><b>{c.id}</b> {c.detail}</span><span class="c-mut">{c.since}</span></div>
        {/each}
      </div>
    {/if}
    <p class="foot">{page.hint}</p>
  {/if}
</section>
