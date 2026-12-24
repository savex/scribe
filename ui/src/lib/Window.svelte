<script lang="ts">
  // The window of the mockup (workfiles/ui_mockup/tauri.html): navigation with a Modules
  // section, the 5-line summary, banners, the page, the status bar and the key line. Clicks
  // send the key they stand for; nothing here is focusable, so every key reaches scribe.
  import Summary from "./Summary.svelte";
  import Banners from "./Banners.svelte";
  import Page from "./Page.svelte";
  import StatusBar from "./StatusBar.svelte";
  import KeyLine from "./KeyLine.svelte";
  import Tooltip from "./Tooltip.svelte";
  import type { Actions, AppInfo, Screen, Section, Tab } from "./types";

  interface Props {
    screen: Screen;
    info?: AppInfo | null;
    onkey: (key: string) => void;
    onrow: (index: number) => void;
    onsort?: (value: string) => void;
    oncontrol?: (name: string) => void;
    /** The Settings choice of capture adapters; empty: every connected one. */
    oninterfaces?: (names: string[]) => void;
    /** A filter button above a list, by its id. */
    onfilter?: (id: string) => void;
    onexport: () => void;
    onautostart?: (on: boolean) => void;
    onrows: (rows: number) => void;
    actions: Actions;
  }
  let { screen, info = null, onkey, onrow, onsort = () => {}, oncontrol = () => {}, oninterfaces = () => {}, onfilter = () => {}, onexport, onautostart = () => {}, onrows, actions }: Props = $props();

  const sections: [Section, string | null][] = [
    ["main", null],
    ["modules", "Modules"],
    ["more", "More"],
  ];
  const inSection = (tabs: Tab[], s: Section) => tabs.filter((t) => t.section === s);
  const openAlerts = $derived(
    screen.page.page === "alerts" ? screen.page.open : Number(screen.summary?.hosts.alerts_open ?? 0),
  );
</script>

<div class="win">
  <div class="body">
    <nav aria-label="Pages">
      {#each sections as [section, title] (section)}
        {@const tabs = inSection(screen.tabs, section)}
        {#if tabs.length > 0}
          {#if title}<div class="sec">{title}</div>{/if}
          {#each tabs as tab (tab.label)}
            <button
              type="button"
              tabindex="-1"
              class:on={tab.active}
              class:off={tab.off}
              aria-current={tab.active ? "page" : undefined}
              title={tab.off ? `${tab.label} is off: open it to turn it on` : undefined}
              onmousedown={(e) => e.preventDefault()}
              onclick={() => actions.openTab(screen.tabs.indexOf(tab))}
            >
              <span class="lbl">{tab.label}</span>
              {#if tab.label === "Alerts" && openAlerts > 0}
                <span class="count">{openAlerts}</span>
              {:else if tab.off}
                <span class="offtag">off</span>
              {:else if tab.key}
                <kbd>{tab.key}</kbd>
              {/if}
            </button>
          {/each}
        {/if}
      {/each}
      <div class="grow"></div>
    </nav>
    <main>
      <Summary summary={screen.summary} />
      <Banners banners={screen.banners} />
      {#if screen.loading}<div class="loading" aria-live="polite">{screen.loading}</div>{/if}
      <Page page={screen.page} {info} {onkey} {onrow} {onsort} {oncontrol} {oninterfaces} {onfilter} {onexport} {onautostart} {onrows} {actions} />
    </main>
  </div>
  <StatusBar bar={screen.status_bar} {onkey} />
  <KeyLine items={screen.key_line.items} {onkey} />
  <Tooltip />
</div>
