<script lang="ts">
  // The desktop's start page (ui-spec 5): the figures and the latest alerts beside the daemon
  // card (one row, the same height), then connections per hour across the page, then the busiest
  // hosts across the page down to the bottom. A busiest host opens in the host drawer.
  import Chart from "./Chart.svelte";
  import { OVERVIEW } from "./about";
  import { tip } from "./tip";
  import type { OverviewPage } from "./types";

  let { page, onrow, onkey }: { page: OverviewPage; onrow: (i: number) => void; onkey: (k: string) => void } = $props();
  const tone = (t: string) => (t === "error" ? "c-err" : t === "warn" ? "c-warn" : t === "ok" ? "c-ok" : t === "accent" ? "c-acc" : "");
  /** The latest alerts shown under the figures: enough to see what came in, the rest on Alerts. */
  const LATEST = 3;
</script>

<!-- Rows and alerts are clicked with the mouse; the keyboard reaches the same pages by number. -->
<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions, a11y_no_static_element_interactions -->
<section class="page overview" aria-label="Overview">
  <h2>Overview</h2>
  {#if page.first_launch}
    <div class="empty first">
      <h3>Nothing recorded yet</h3>
      <p>{page.first_launch}</p>
    </div>
  {/if}
  <div class="ovrow">
    <div class="ovleft">
      <div class="kpis">
        {#each page.kpis as k (k.label)}
          <div class="kpi"><div class="l"><span {...tip(OVERVIEW[k.label], k.label)}>{k.label}</span></div><div class="v {tone(k.tone)}">{k.value}</div></div>
        {/each}
      </div>
      <div class="card latest">
        <h3>Latest alerts</h3>
        {#each page.latest_alerts.slice(0, LATEST) as a (a.id)}
          <div class="row click" onclick={() => onkey("4")}>
            <span>{a.acknowledged ? "✓ " : ""}{a.host} <small class="c-mut">{a.when}</small></span>
            <span class="pill {a.reason === 'plaintext' || a.reason === 'raw_ip' ? 'p-err' : 'p-warn'}">{a.reason}</span>
          </div>
        {:else}
          <p class="c-mut">none</p>
        {/each}
      </div>
    </div>
    <div class="card daemon">
      <h3>Daemon</h3>
      {#each page.daemon as r (r.label)}
        <div class="row"><span {...tip(OVERVIEW[r.label] ?? "Where scribed keeps its records, and whether it can be written.", r.label)}>{r.label}</span><span class={tone(r.tone)}>{r.value}</span></div>
      {/each}
    </div>
  </div>
  <div class="card ovchart">
    <h3>Connections per hour</h3>
    {#if page.chart}
      <Chart chart={page.chart} label="Connections per hour, every host" />
    {:else}
      <p class="c-mut">no hourly counts from this scribed</p>
    {/if}
  </div>
  <div class="card busiest">
    <h3>Busiest hosts</h3>
    {#if page.busiest.length === 0}
      <p class="c-mut">none yet</p>
    {:else}
      <div class="scroll">
        <table>
          <tbody>
            {#each page.busiest as h, i (h.name)}
              <tr class="click" onclick={() => onrow(i)}>
                <td class="name">
                  {h.name}
                  {#if h.new}<span class="pill p-warn">new</span>{/if}
                  {#if h.plaintext}<span class="pill p-err">plain</span>{/if}
                </td>
                <td>{h.last}</td>
                <td class="num">{h.conns}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>
</section>
