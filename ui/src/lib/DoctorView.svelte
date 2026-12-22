<script lang="ts">
  // Doctor (ui-spec 2.8): why scribe might not be working, each item with what is wrong and
  // what to do; errors first. Built by scribe-ui-core, also when scribed can't be reached.
  import type { DoctorPage } from "./types";

  let { page }: { page: DoctorPage } = $props();
  const pill = (t: string) => (t === "error" ? "p-err" : t === "warn" ? "p-warn" : t === "ok" ? "p-ok" : "p-acc");
  const word = (t: string) => (t === "error" ? "problem" : t === "warn" ? "warning" : t === "ok" ? "ok" : "note");
</script>

<section class="page doctor" aria-label="Doctor">
  <h2>
    Doctor
    {#if page.problems > 0}
      <span class="pill p-err">{page.problems} to look at</span>
    {:else}
      <span class="pill p-ok">all good</span>
    {/if}
  </h2>
  {#each page.items as item, i (i)}
    <div class="card item">
      <span class="pill {pill(item.tone)}">{word(item.tone)}</span>
      <span class="title">{item.title}</span>
      {#if item.detail}<span class="detail">{item.detail}</span>{/if}
      {#if item.fix}<span class="fix">{item.fix}</span>{/if}
    </div>
  {/each}
</section>
