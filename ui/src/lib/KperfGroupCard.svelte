<script lang="ts">
  // One group of kperf's values (scribe-ui-core's kperf_groups): shares, times on one scale,
  // rates with their own trend, errors against their limit, or a table by interface, disk, host
  // or resolver. Positions come as thousandths of the scale and are drawn as SVG attributes,
  // never inline styles, so the strict CSP holds.
  import { tip as explain } from "./tip";
  import type { KperfGroup, KperfItem } from "./types";

  let { group }: { group: KperfGroup } = $props();
  const W = 1000;
  const H = 12;
  const tip = (i: KperfItem) => [i.label, i.value || i.cells.join(" · "), i.limit].filter(Boolean).join(" · ");
  const points = (values: number[]) =>
    values.map((v, i) => `${(i * W) / Math.max(1, values.length - 1)},${H - 1 - (v / 1000) * (H - 2)}`).join(" ");
  // The time scales' marks: 1, 10, 100 ms and so on, each a third of 1–1,000 ms.
  const decades = [333, 667];
</script>

{#snippet trend(item: KperfItem)}
  {#if item.trend_values.length > 1}
    <svg class="line" viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img" aria-label="Last {item.trend_values.length} readings of {item.label}">
      <polyline points={points(item.trend_values)} />
    </svg>
  {/if}
{/snippet}

{#snippet scale(item: KperfItem)}
  {#if item.at !== null}
    <svg class="scale" class:over={item.over} viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img" aria-label={tip(item)}>
      <title>{tip(item)}</title>
      {#if group.kind === "times"}
        <line class="base" x1="0" y1={H / 2} x2={W} y2={H / 2} />
        {#each decades as x (x)}<line class="tick" x1={x} y1="3" x2={x} y2={H - 3} />{/each}
        <rect class="fill" x={Math.min(W - 24, Math.max(0, item.at - 12))} y="1" width="24" height={H - 2} />
      {:else if group.kind === "spans"}
        <line class="base" x1="0" y1={H / 2} x2={W} y2={H / 2} />
        {#if item.end !== null}<line class="far" x1={item.at} y1={H / 2} x2={item.end} y2={H / 2} />{/if}
        <rect class="fill" x={item.from ?? item.at} y="2" width={Math.max(12, item.at - (item.from ?? item.at))} height={H - 4} />
      {:else}
        <rect class="track" width={W} height={H} />
        <rect class="fill" width={item.at === 0 ? 0 : Math.max(6, item.at)} height={H} />
      {/if}
      {#if item.limit_at !== null && group.kind !== "errors"}
        <rect class="limit" x={Math.min(W - 6, item.limit_at)} width="6" height={H} />
      {/if}
    </svg>
  {/if}
{/snippet}

<section class="group" aria-label={group.title}>
  <h4>{group.title}{#if group.note}<span class="c-mut">{group.note}</span>{/if}</h4>
  {#if group.columns.length > 0}
    <table>
      <thead><tr>
        {#each group.columns as c, i (i)}<th class:num={i > 0}><span {...explain(group.columns_about[i], c)}>{c}</span></th>{/each}
        <th class="wide">{group.kind === "spans" ? "p50 to " + group.columns[2] + ", line to max" : "trend"}</th>
      </tr></thead>
      <tbody>
        {#each group.items as item (item.label)}
          <tr>
            <td class:c-mut={item.missing} {...explain(item.about, item.label)}>{item.label}</td>
            {#each item.cells as c, i (i)}<td class="num" class:c-err={item.over && i === 1}>{c}{item.over && i === 1 ? " !" : ""}</td>{/each}
            <td class="wide">{#if group.kind === "spans"}{@render scale(item)}{:else}{@render trend(item)}{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <dl>
      {#each group.items as item, i (i)}
        <dt {...explain(item.about, item.label)}>{item.label}</dt>
        <dd class="bar">{#if item.at !== null}{@render scale(item)}{:else}{@render trend(item)}{/if}</dd>
        <dd class="num" class:c-mut={item.missing} class:c-err={item.over}>{item.value}{item.over ? " !" : ""}</dd>
        <dd class="lim c-mut">{item.limit}</dd>
      {/each}
    </dl>
  {/if}
</section>

<style>
  .group { border: 1px solid var(--border); border-radius: 8px; background: var(--win); padding: 8px 12px 10px; min-width: 0; }
  h4 { display: flex; justify-content: space-between; gap: 10px; margin: 0 0 6px; text-transform: none; letter-spacing: 0; color: var(--text); font-size: calc(13px * var(--scale)); }
  h4 span { font-weight: 400; font-size: calc(11px * var(--scale)); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  dl { display: grid; grid-template-columns: minmax(90px, max-content) minmax(40px, 1fr) max-content max-content; gap: 5px 10px; align-items: center; margin: 0; font-size: calc(12.5px * var(--scale)); }
  dt { color: var(--sec); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 220px; }
  dd { margin: 0; }
  .lim { font-size: calc(11px * var(--scale)); white-space: nowrap; }
  .bar { min-width: 0; }
  svg { display: block; width: 100%; height: calc(10px * var(--scale)); }
  svg.line { height: calc(16px * var(--scale)); }
  polyline { fill: none; stroke: var(--bar); stroke-width: 1.5; vector-effect: non-scaling-stroke; }
  .track { fill: var(--s0); }
  .fill { fill: var(--bar); }
  .over .fill { fill: var(--err); }
  .limit { fill: var(--warn); }
  .base { stroke: var(--border); vector-effect: non-scaling-stroke; }
  .tick { stroke: var(--all); vector-effect: non-scaling-stroke; }
  .far { stroke: var(--bar); stroke-width: 1.5; vector-effect: non-scaling-stroke; }
  table { font-size: calc(12.5px * var(--scale)); }
  th, td { height: calc(24px * var(--scale)); }
  td:first-child, th:first-child { padding-left: 0; max-width: 200px; }
  .wide { width: 40%; min-width: 80px; }
  tbody tr:last-child td { border-bottom: 0; }
</style>
