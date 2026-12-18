<script lang="ts">
  // States that change the whole screen: not reachable, version mismatch, hibernating, …
  import type { Banner } from "./types";

  let { banners }: { banners: Banner[] } = $props();
  function text(b: Banner): [string, string] {
    switch (b.banner) {
      case "connecting":
        return ["Connecting", `to scribed at ${b.socket}`];
      case "unreachable":
        return ["Can't reach scribed", `${b.socket}: ${b.error} · retry in ${b.retry_in}`];
      case "refused":
        return ["Refused", `${b.socket}: ${b.error}`];
      case "version_mismatch":
        return ["Version mismatch", b.text];
      case "hibernating":
        return ["Hibernating", `${b.until ? `until ${b.until}` : "until woken"} — capture is paused, nothing is recorded`];
      case "first_launch":
        return ["Nothing recorded yet", b.text];
      case "module_failed":
        return ["Module failed", b.text];
    }
  }
  const tone = (b: Banner) =>
    b.banner === "hibernating" || b.banner === "connecting" || b.banner === "first_launch"
      ? "acc"
      : b.banner === "module_failed"
        ? "warn"
        : "err";
</script>

{#each banners as b, i (i)}
  {@const [title, rest] = text(b)}
  <div class="banner b-{tone(b)}" role="status"><b>{title}</b>&nbsp;— {rest}</div>
{/each}
