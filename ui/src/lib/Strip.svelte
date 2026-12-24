<script lang="ts">
  // A row's last 24 hours, one cell per hour. The shades are scribe-ui-core's fixed steps, so
  // the same shade means the same count on every row.
  let { levels, values }: { levels: number[]; values: number[] } = $props();
  const total = $derived(values.reduce((a, b) => a + b, 0).toLocaleString("en"));
  const ago = (i: number) => (i === values.length - 1 ? "this hour" : `${values.length - 1 - i} h ago`);
</script>

{#if levels.length > 0}
  <svg class="strip" viewBox="0 0 {levels.length * 10} 12" preserveAspectRatio="none" role="img" aria-label="{total} connections in 24 hours">
    {#each levels as level, i (i)}
      <rect class="s{level}" x={i * 10} width="9" height="12"><title>{ago(i)}: {values[i].toLocaleString("en")}</title></rect>
    {/each}
  </svg>
{/if}
