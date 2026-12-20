<script lang="ts">
  // Settings (ui-spec 5): the config scribed runs with (read only, secrets as <set>), the
  // controls (each one an administrator's call: the OS asks, scribed audits it), export, start at
  // login and About. Resets ask for a second click first.
  import type { AppInfo, SettingsPage } from "./types";

  interface Props {
    page: SettingsPage;
    info: AppInfo | null;
    onkey: (k: string) => void;
    oncontrol: (name: string) => void;
    onexport: () => void;
    onautostart: (on: boolean) => void;
  }
  let { page, info, onkey, oncontrol, onexport, onautostart }: Props = $props();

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
</script>

<section class="page" aria-label="Settings">
  <h2>Settings</h2>
  <div class="grid2">
    <div>
      <div class="card">
        <h3>Daemon</h3>
        <div class="row"><span>scribed</span><span>{page.daemon_version || "—"} · API v{page.api_version}</span></div>
        <div class="row"><span>Mode</span><span class="mode-{page.mode}">{page.mode || "—"}</span></div>
        <div class="row"><span>State</span><span class:c-acc={hibernating}>{page.run_state || "—"}</span></div>
        <div class="buttons">
          <button type="button" tabindex="-1" onmousedown={keep} onclick={() => onkey("m")}>Change mode… <kbd>m</kbd></button>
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
