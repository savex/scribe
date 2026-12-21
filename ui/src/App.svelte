<script lang="ts">
  // Talks to the app: one screen in, keys and clicks out. Everything shown comes from the view
  // models of `scribe-ui-core`.
  import { onMount } from "svelte";
  import Window from "./lib/Window.svelte";
  import * as ipc from "./lib/ipc";
  import { scribeKey } from "./lib/keys";
  import type { AppInfo, Screen } from "./lib/types";

  let current = $state<Screen | null>(null);
  let info = $state<AppInfo | null>(null);
  let rows = 0;

  const draw = (s: Screen) => (current = s);
  const send = (p: Promise<Screen>) => p.then(draw).catch((e) => console.error(e));
  const readInfo = (p: Promise<AppInfo>) => p.then((i) => (info = i)).catch((e) => console.error(e));

  // The Settings page shows start at login as the OS has it: read again each time it opens.
  let onSettings = false;
  $effect(() => {
    const now = current?.page.page === "settings";
    if (now && !onSettings) readInfo(ipc.appInfo());
    onSettings = now;
  });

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
    {info}
    onkey={(k) => send(ipc.key(k))}
    onrow={(i) => send(ipc.clickRow(i))}
    onsort={(v) => send(ipc.sort(v))}
    onfilter={(id) => send(ipc.filter(id))}
    oncontrol={(name) => send(ipc.control(name))}
    oninterfaces={(names) => send(ipc.setInterfaces(names))}
    onexport={() => send(ipc.exportData())}
    onautostart={(on) => readInfo(ipc.setAutostart(on))}
    {onrows}
  />
{:else}
  <div class="starting">scribe</div>
{/if}
