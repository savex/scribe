<script lang="ts">
  // The desktop's start page (ui-spec 5): figures, connections per hour, busiest hosts, latest
  // alerts and the daemon card, as in the mockup. A busiest host opens in the host drawer.
  import Chart from "./Chart.svelte";
  import type { OverviewPage } from "./types";

  let { page, onrow, onkey }: { page: OverviewPage; onrow: (i: number) => void; onkey: (k: string) => void } = $props();
  const tone = (t: string) => (t === "error" ? "c-err" : t === "warn" ? "c-warn" : t === "ok" ? "c-ok" : t === "accent" ? "c-acc" : "");
</script>

<!-- Rows and alerts are clicked with the mouse; the keyboard reaches the same pages by number. -->
<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions, a11y_no_static_element_interactions -->
<section class="page" aria-label="Overview">
  <h2>Overview</h2>
  {#if page.first_launch}
    <div class="empty first">
      <h3>Nothing recorded yet</h3>
      <p>{page.first_launch}</p>
    </div>
  {/if}
  <div class="kpis">
    {#each page.kpis as k (k.label)}
      <div class="kpi"><div class="l">{k.label}</div><div class="v {tone(k.tone)}">{k.value}</div></div>
    {/each}
  </div>
  <div class="grid2">
    <div>
      <div class="card">
        <h3>Connections per hour</h3>
        {#if page.chart}
          <Chart chart={page.chart} label="Connections per hour, every host" />
        {:else}
          <p class="c-mut">no hourly counts from this scribed</p>
        {/if}
      </div>
      <div class="card">
        <h3>Busiest hosts</h3>
        {#if page.busiest.length === 0}
          <p class="c-mut">none yet</p>
        {:else}
          <table>
            <tbody>
              {#each page.busiest as h, i (h.name)}
                <tr class="click" onclick={() => onrow(i)}>
                  <td>
                    {h.name}
                    {#if h.new}<span class="pill p-warn">new</span>{/if}
                    {#if h.plaintext}<span class="pill p-err">plain</span>{/if}
                  </td>
                  <td class="num">{h.conns}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    </div>
    <div>
      <div class="card">
        <h3>Latest alerts</h3>
        {#each page.latest_alerts as a (a.id)}
          <div class="row click" onclick={() => onkey("4")}>
            <span>{a.acknowledged ? "✓ " : ""}{a.host}<br /><small class="c-mut">{a.when}</small></span>
            <span class="pill {a.reason === 'plaintext' || a.reason === 'raw_ip' ? 'p-err' : 'p-warn'}">{a.reason}</span>
          </div>
        {:else}
          <p class="c-mut">none</p>
        {/each}
      </div>
      <div class="card">
        <h3>Daemon</h3>
        {#each page.daemon as r (r.label)}
          <div class="row"><span>{r.label}</span><span class={tone(r.tone)}>{r.value}</span></div>
        {/each}
      </div>
    </div>
  </div>
</section>
