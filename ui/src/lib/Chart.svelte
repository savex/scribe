<script lang="ts">
  // Connections per bucket as bars, drawn in SVG: geometry is SVG attributes, never inline
  // styles, so the strict CSP holds.
  import type { Chart } from "./types";

  let { chart, label }: { chart: Chart; label: string } = $props();
  const W = 480;
  const H = 96;
  const max = $derived(Math.max(1, ...chart.values));
  const step = $derived(W / Math.max(1, chart.values.length));
</script>

<figure class="chart">
  <svg viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img" aria-label="{label}: {chart.total} in {chart.window}">
    {#each chart.values as v, i (i)}
      {@const h = v === 0 ? 0 : Math.max(2, (v / max) * (H - 4))}
      <rect class="bar" x={i * step + 1} y={H - h} width={Math.max(1, step - 2)} height={h}><title>{v}</title></rect>
    {/each}
    <line class="axis" x1="0" y1={H - 0.5} x2={W} y2={H - 0.5} />
  </svg>
  <figcaption><span>{chart.window} ago</span><span>{chart.total} connections</span><span>now</span></figcaption>
</figure>
