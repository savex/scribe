<script lang="ts">
  // The page area. Step 4 draws the lists and the Keys page plainly; host details, module pages
  // and Settings are placeholders until step 5 (ui-spec 8).
  import type { PageView } from "./types";

  interface Props {
    page: PageView;
    onrow: (index: number) => void;
    onexport: () => void;
    onrows: (rows: number) => void;
  }
  let { page, onrow, onexport, onrows }: Props = $props();

  // Host rows that fit: the list's height over one row's (CSS --row, 30 px).
  const ROW = 30;
  let listHeight = $state(0);
  $effect(() => {
    if (page.page === "hosts" && listHeight > 0) onrows(Math.max(1, Math.floor(listHeight / ROW) - 1));
  });
  const titles: Record<string, string> = {
    keys: "Keys",
    hosts: "Hosts",
    host_detail: "Host",
    alerts: "Alerts",
    programs: "Programs",
    module: "Module",
    settings: "Settings",
  };
</script>

<!-- Rows are clicked with the mouse; the keyboard moves the selection through scribe's keys
     (j k ↑ ↓ Enter), so rows take no focus of their own. -->
<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
<section class="page" aria-label={titles[page.page]}>
  {#if page.page === "hosts"}
    <h2>
      Hosts{#if page.total !== null}<span class="pill p-mut">{page.total}</span>{/if}
      {#if page.editing !== null}<span class="search">/ {page.editing}▏</span>{:else if page.search}<span class="search">“{page.search}”</span>{/if}
    </h2>
    <div class="list" bind:clientHeight={listHeight}>
      {#if page.empty}
        <p class="empty">{page.empty}</p>
      {:else if page.total === null}
        <p class="empty">no host list yet</p>
      {:else}
        <table>
          <thead><tr><th>Host</th><th class="num">Conns</th><th class="num">Sent</th><th>Last</th><th>Security</th><th></th></tr></thead>
          <tbody>
            {#each page.rows as row, i (page.first + i)}
              {#if row}
                <tr class="click" class:sel={row.selected} onclick={() => onrow(row.index)}>
                  <td>{row.name}</td>
                  <td class="num">{row.conns}</td>
                  <td class="num">{row.sent}</td>
                  <td>{row.last}</td>
                  <td class:c-err={row.plaintext}>{row.security}</td>
                  <td>
                    {#if row.new}<span class="pill p-warn">new</span>{/if}
                    {#if row.alerted}<span class="pill p-err">alert</span>{/if}
                  </td>
                </tr>
              {:else}
                <tr><td colspan="6" class="c-mut">…</td></tr>
              {/if}
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
    <p class="foot">{page.footer}</p>
  {:else if page.page === "alerts"}
    <h2>Alerts<span class="pill p-err">{page.open} open</span><span class="pill p-mut">{page.acknowledged} acked</span></h2>
    {#if page.empty}
      <p class="empty">{page.empty}</p>
    {:else}
      <table>
        <thead><tr><th>When</th><th>Host</th><th>Reason</th><th>Process</th></tr></thead>
        <tbody>
          {#each page.rows as row, i (row.id)}
            <tr class="click" class:sel={row.selected} class:acked={row.acknowledged} onclick={() => onrow(i)}>
              <td>{row.when}</td>
              <td>{row.acknowledged ? "✓ " : ""}{row.host}</td>
              <td><span class="pill {row.reason === 'plaintext' || row.reason === 'raw_ip' ? 'p-err' : 'p-warn'}">{row.reason}</span></td>
              <td class="mono">{row.process}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
    <p class="foot">{page.footer}</p>
  {:else if page.page === "programs"}
    <h2>Programs{#if page.total !== null}<span class="pill p-mut">{page.total}</span>{/if}</h2>
    {#if page.loading}
      <p class="empty">loading…</p>
    {:else if page.empty}
      <p class="empty">{page.empty}</p>
    {:else}
      <table>
        <thead><tr><th>Program</th><th class="num">Hosts</th><th class="num">Conns</th><th class="num">Sent</th><th>Last</th></tr></thead>
        <tbody>
          {#each page.rows as row, i (row.path)}
            <tr class="click" class:sel={row.selected} onclick={() => onrow(i)}>
              <td title={row.path}>{row.name}</td>
              <td class="num">{row.hosts}</td>
              <td class="num">{row.conns}</td>
              <td class="num">{row.sent}</td>
              <td>{row.last}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
    <p class="foot">{page.footer}</p>
  {:else if page.page === "keys"}
    <h2>Keys</h2>
    <table class="keys">
      <thead><tr><th>Key</th><th>Switch</th><th>Values</th><th>Now</th></tr></thead>
      <tbody>
        {#each page.switches as sw (sw.key)}
          <tr><td><kbd>{sw.key}</kbd></td><td>{sw.label}</td><td>{sw.values.join(" / ")}</td><td><b>{sw.current}</b></td></tr>
        {/each}
      </tbody>
    </table>
    <table class="keys">
      <tbody>
        {#each page.keys as [k, what] (k)}
          <tr><td><kbd>{k}</kbd></td><td colspan="3">{what}</td></tr>
        {/each}
      </tbody>
    </table>
  {:else if page.page === "settings"}
    <h2>Settings</h2>
    <p class="placeholder">The read-only config and the controls come with phase 16 step 5.</p>
    <p>scribed {page.daemon_version || "—"} · API v{page.api_version}{#if page.control}&nbsp;· read only: {page.control}{/if}</p>
    <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()} onclick={onexport}>Export hosts and baseline…</button>
  {:else if page.page === "module"}
    <h2>{page.id}<span class="pill p-mut">{page.state}</span></h2>
    <p>health: {page.health}</p>
    <p class="placeholder">The module's own page comes with phase 16 step 5.</p>
    <p class="foot">{page.hint}</p>
  {:else}
    <h2>{page.name}</h2>
    <p class="placeholder">Host details come with phase 16 step 5.</p>
    <p class="foot">{page.hint}</p>
  {/if}
</section>
