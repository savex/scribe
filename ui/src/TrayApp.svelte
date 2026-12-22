<script lang="ts">
  // The popover window: the same screens as the main window, drawn as the tray popover.
  import { onMount } from "svelte";
  import Tray from "./lib/Tray.svelte";
  import * as ipc from "./lib/ipc";
  import type { Screen } from "./lib/types";

  let current = $state<Screen | null>(null);
  const draw = (s: Screen) => (current = s);

  onMount(() => {
    const unlisten = ipc.onScreen("tray", draw);
    ipc.screen().then(draw).catch((e) => console.error(e));
    return () => {
      unlisten.then((f) => f());
    };
  });
</script>

{#if current}
  <Tray
    tray={current.tray}
    onopen={() => ipc.showMain().catch((e) => console.error(e))}
    oncontrol={(name) => ipc.control(name).then(draw).catch((e) => console.error(e))}
  />
{/if}
