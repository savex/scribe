<script lang="ts">
  // Talks to the app: one screen in, keys and clicks out. Everything shown comes from the view
  // models of `scribe-ui-core`.
  import { onMount } from "svelte";
  import Window from "./lib/Window.svelte";
  import * as ipc from "./lib/ipc";
  import { scribeKey } from "./lib/keys";
  import type { Screen } from "./lib/types";

  let current = $state<Screen | null>(null);
  let rows = 0;

  const draw = (s: Screen) => (current = s);
  const send = (p: Promise<Screen>) => p.then(draw).catch((e) => console.error(e));

  onMount(() => {
    const unlisten = ipc.onScreen(draw);
    send(ipc.screen());
    const onKey = (e: KeyboardEvent) => {
      const name = scribeKey(e);
      if (name === null) return;
      e.preventDefault();
      send(ipc.key(name));
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      unlisten.then((f) => f());
    };
  });

  function onrows(n: number) {
    if (n > 0 && n !== rows) {
      rows = n;
      send(ipc.setRows(n));
    }
  }
</script>

{#if current}
  <Window
    screen={current}
    onkey={(k) => send(ipc.key(k))}
    onrow={(i) => send(ipc.clickRow(i))}
    onexport={() => send(ipc.exportData())}
    {onrows}
  />
{:else}
  <div class="starting">scribe</div>
{/if}
