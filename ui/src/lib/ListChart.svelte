<script lang="ts">
  // The chart above the host and program lists: every connection per hour over the last 24 hours
  // in gray, the selected row's part in blue, and the legend of the strips in the trend column.
  // Geometry is SVG attributes, never inline styles, so the strict CSP holds.
  import type { ListChart } from "./types";

  let { chart }: { chart: ListChart | null } = $props();
  const W = 960;
  const H = 72;
  /** Connections an hour from which each shade starts (scribe-ui-core's SHADE_STEPS). */
  const STEPS = [0, 1, 3, 10, 30, 100, 300];
  const values = $derived(chart?.values ?? []);
  const max = $derived(Math.max(1, ...values));
  const step = $derived(W / Math.max(1, values.length));
  const height = (v: number) => (v === 0 ? 0 : Math.max(2, (v / max) * (H - 4)));
  const ago = (i: number) => (i === values.length - 1 ? "this hour" : `${values.length - 1 - i} h ago`);
  const tip = (i: number, v: number) =>
    `${ago(i)}: ${v.toLocaleString("en")} connections` +
    (chart?.name ? `, ${(chart.row_values[i] ?? 0).toLocaleString("en")} of ${chart.name}` : "");
</script>

<figure class="chart listchart">
  <figcaption class="what">
    {#if !chart}<span>reading the last 24 hours…</span>
    {:else if chart.name}
      <span class="key"></span><b title={chart.name}>{chart.name}</b><span class="of">{chart.row_total} of {chart.total} connections in 24 h</span>
    {:else}<span>{chart.total} connections in 24 h</span>{/if}
  </figcaption>
  <svg viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img"
    aria-label={chart ? `Connections per hour, last 24 hours: ${chart.total}${chart.name ? `, ${chart.row_total} of ${chart.name}` : ""}` : "Connections per hour"}>
    {#each values as v, i (i)}
      {@const all = height(v)}
      {@const mine = Math.min(all, height(chart?.row_values[i] ?? 0))}
      <g>
        <title>{tip(i, v)}</title>
        <rect class="hit" x={i * step} y="0" width={step} height={H} />
        <rect class="all" x={i * step + 2} y={H - all} width={step - 4} height={all} />
        <rect class="bar" x={i * step + 2} y={H - mine} width={step - 4} height={mine} />
      </g>
    {/each}
    <line class="axis" x1="0" y1={H - 0.5} x2={W} y2={H - 0.5} />
  </svg>
  <figcaption>
    <span class="end">24 h ago</span>
    <span class="shades">connections an hour:
      {#each STEPS as from, i (from)}<span class="step"><svg class="shade" viewBox="0 0 10 10" aria-hidden="true"><rect class="s{i}" width="10" height="10" /></svg>{from}{i === STEPS.length - 1 ? "+" : ""}</span>{/each}
    </span>
    <span class="end">now</span>
  </figcaption>
</figure>
