<script lang="ts">
  // Settings (ui-spec 5): the config scribed runs with (read only, secrets as <set>), the
  // controls (each one an administrator's call: the OS asks, scribed audits it), the mode as a
  // choice (the same countdown as Alt+L / Alt+C / Alt+A), the capture adapters, export, start at
  // login and About. Resets ask for a second click first.
  import type { AppInfo, SettingsPage } from "./types";

  interface Props {
    page: SettingsPage;
    info: AppInfo | null;
    onkey: (k: string) => void;
    oncontrol: (name: string) => void;
    oninterfaces?: (names: string[]) => void;
    onexport: () => void;
    onautostart: (on: boolean) => void;
  }
  let { page, info, onkey, oncontrol, oninterfaces = () => {}, onexport, onautostart }: Props = $props();

  let confirming = $state<string | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;
  function twice(name: string) {
    clearTimeout(timer);
    if (confirming === name) {
      confirming = null;
      oncontrol(name);
      return;
    }
    confirming = name;
    timer = setTimeout(() => (confirming = null), 5000);
  }
  const keep = (e: MouseEvent) => e.preventDefault();
  const hibernating = $derived(page.run_state === "hibernating");
  const readOnly = $derived(page.control !== null);

  // The modes, each with the key that picks it.
  const MODES: [string, string][] = [
    ["learn", "l"],
    ["caution", "c"],
    ["alert", "a"],
  ];

  // An adapter's box turned: the new list goes to scribed; the box shows what scribed says, so
  // it turns back until the answer comes (or for good if the change is refused).
  let adapterNote = $state<string | null>(null);
  function turn(e: Event & { currentTarget: HTMLInputElement }, name: string, was: boolean) {
    e.currentTarget.checked = was;
    const base = page.chosen.length > 0 ? page.chosen : page.interfaces.filter((a) => a.captured).map((a) => a.name);
    const next = base.includes(name) ? base.filter((n) => n !== name) : [...base, name];
    if (next.length === 0) {
      adapterNote = "Keep at least one adapter, or capture on every connected one.";
      return;
    }
    adapterNote = null;
    oninterfaces(next);
  }
  const sourceText: Record<string, string> = {
    auto: "Every connected adapter, chosen automatically.",
    config: "Chosen in scribe.toml ([sensor] interfaces).",
    scribed: "Chosen here or with scribe interfaces set; kept across restarts until scribe.toml's list changes.",
  };
</script>

<section class="page" aria-label="Settings">
  <h2>Settings</h2>
  <div class="grid2">
    <div>
      <div class="card">
        <h3>Daemon</h3>
        <div class="row"><span>scribed</span><span>{page.daemon_version || "—"} · API v{page.api_version}</span></div>
        <div class="row">
          <span id="mode-label">Mode</span>
          <span class="modes" role="radiogroup" aria-labelledby="mode-label">
            {#each MODES as [m, k] (m)}
              <button type="button" role="radio" tabindex="-1" class="mode mode-{m}" aria-checked={page.mode === m}
                disabled={readOnly} onmousedown={keep} onclick={() => onkey(`Alt+${k}`)}
                title="Alt+{k.toUpperCase()} (Option on a Mac)">{m}</button>
            {/each}
          </span>
        </div>
        <div class="row"><span>State</span><span class:c-acc={hibernating}>{page.run_state || "—"}</span></div>
        <div class="buttons">
          {#if hibernating}
            <button type="button" tabindex="-1" onmousedown={keep} onclick={() => oncontrol("wakeup")}>Wake up</button>
          {:else}
            <button type="button" tabindex="-1" onmousedown={keep} onclick={() => oncontrol("pause_hour")}>Hibernate for 1 hour</button>
          {/if}
          <button type="button" tabindex="-1" onmousedown={keep} class:confirm={confirming === "reset_counters"} onclick={() => twice("reset_counters")}>
            {confirming === "reset_counters" ? "Click again to reset" : "Reset counters…"}
          </button>
          <button type="button" tabindex="-1" onmousedown={keep} class:confirm={confirming === "reset_caches"} onclick={() => twice("reset_caches")}>
            {confirming === "reset_caches" ? "Click again to clear" : "Clear caches…"}
          </button>
          <button type="button" tabindex="-1" onmousedown={keep} onclick={() => oncontrol("reload_config")}>Reload config</button>
        </div>
        <p class="note">
          {#if page.control}Read only: {page.control}{:else}Changes need an administrator: the OS may ask for a password each time. Every change is written to the audit log.{/if}
        </p>
      </div>
      <div class="card">
        <h3>Capture</h3>
        {#if page.interfaces.length === 0}
          <p class="c-mut">This scribed lists no adapters to choose (older than the app, or its sensor has none).</p>
        {:else}
          <ul class="adapters" aria-label="Capture adapters">
            {#each page.interfaces as a (a.name)}
              <li>
                <label class="check" title={a.name}>
                  <input type="checkbox" tabindex="-1" checked={a.captured} disabled={readOnly}
                    onchange={(e) => turn(e, a.name, a.captured)} />
                  {a.label}
                  {#if !a.connected}<span class="pill p-mut">disconnected</span>{/if}
                </label>
                {#if a.addresses}<span class="c-mut mono">{a.addresses}</span>{/if}
              </li>
            {/each}
          </ul>
          <div class="buttons">
            <button type="button" tabindex="-1" onmousedown={keep} disabled={readOnly || page.chosen.length === 0}
              onclick={() => oninterfaces([])}>Every connected adapter</button>
          </div>
          <p class="note">{adapterNote ?? sourceText[page.interfaces_source] ?? ""}</p>
        {/if}
      </div>
      <div class="card">
        <h3>This app</h3>
        <div class="buttons">
          <button type="button" tabindex="-1" onmousedown={keep} onclick={onexport}>Export hosts and baseline…</button>
        </div>
        <label class="check">
          <input
            type="checkbox"
            tabindex="-1"
            checked={info?.autostart ?? false}
            disabled={info === null || info.autostart === null}
            onchange={(e) => onautostart(e.currentTarget.checked)}
          />
          Start at login, in the tray
        </label>
        <div class="row"><span>About</span><span>scribe desktop {info?.version ?? ""}</span></div>
      </div>
    </div>
    <div class="card config">
      <h3>Config</h3>
      {#if page.available}
        <p class="c-mut mono">{page.path} · loaded {page.loaded}</p>
        <pre class="toml">{page.toml}</pre>
      {:else}
        <p class="c-mut">This scribed doesn't report its config (older than the desktop app).</p>
      {/if}
    </div>
  </div>
</section>
