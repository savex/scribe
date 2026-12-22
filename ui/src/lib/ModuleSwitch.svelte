<script lang="ts">
  // A module's on/off switch: `[modules] enabled` in scribe.toml, written by the elevated scribe
  // (the OS asks for an administrator), then scribed restarts with the module started or stopped.
  import type { Actions } from "./types";

  let { id, enabled, actions }: { id: string; enabled: boolean; actions: Actions } = $props();
</script>

<div class="card switch">
  <span id="switch-{id}">Module</span>
  <button type="button" role="switch" tabindex="-1" aria-checked={enabled} aria-labelledby="switch-{id}"
    onmousedown={(e) => e.preventDefault()} onclick={() => actions.setModule(id, !enabled)}>{enabled ? "On" : "Off"}</button>
  <p class="note">
    {enabled ? "Turning it off" : "Turning it on"} restarts scribed; the OS asks for an administrator. Keys: <kbd>e</kbd>
  </p>
</div>
