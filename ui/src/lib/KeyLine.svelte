<script lang="ts">
  // The HIEW-style key line: page numbers and the main switches; a click sends the key.
  import type { KeyItem } from "./types";

  let { items, onkey }: { items: KeyItem[]; onkey: (key: string) => void } = $props();
</script>

<div class="keyline" aria-label="Keys">
  {#each items as item (item.key)}
    <button type="button" tabindex="-1" class:on={item.active} onmousedown={(e) => e.preventDefault()} onclick={() => onkey(item.key)}
      ><b>{item.key}</b><em>{item.label}</em></button
    >
  {/each}
</div>
