<script lang="ts">
  // Settings' history card: what the database takes and how long records stay, Clean up now
  // (scribed counts first, the second button deletes) and the keep rules, with a form to add one.
  // Rules of scribe.toml are shown but changed only there.
  import type { Actions, HistoryCard, RecordFilter } from "./types";

  let { card, readOnly, actions }: { card: HistoryCard; readOnly: boolean; actions: Actions } = $props();
  const hold = (e: MouseEvent) => e.preventDefault();
  const DAY = 86_400;

  const AGES: [string, number][] = [
    ["1 day", DAY],
    ["3 days", 3 * DAY],
    ["7 days", 7 * DAY],
    ["30 days", 30 * DAY],
    ["90 days", 90 * DAY],
  ];
  const TIMES: [string, number][] = [
    ["forever", 0],
    ["30 days", 30 * DAY],
    ["90 days", 90 * DAY],
    ["1 year", 365 * DAY],
  ];

  let age = $state(3 * DAY);
  let everything = $state(false);
  const cleanup = $derived(card.cleanup);
  // A changed choice is counted again; Delete always deletes what was counted.
  const count = () => actions.previewCleanup(age, everything);

  let adding = $state(false);
  let program = $state("");
  let host = $state("");
  let port = $state("");
  let address = $state("");
  let type = $state("");
  let hosts = $state("");
  let time = $state(0);
  const portNumber = $derived(port.trim() === "" ? 0 : Number(port));
  const badPort = $derived(!Number.isInteger(portNumber) || portNumber < 0 || portNumber > 65535 || (port.trim() !== "" && portNumber === 0));
  const filter = $derived.by(() => {
    const f: RecordFilter = {};
    if (program.trim()) f.program = program.trim();
    if (host.trim()) f.host = host.trim();
    if (portNumber > 0) f.port = portNumber;
    if (address.trim()) f.address = address.trim();
    if (type) f.conn_type = type;
    if (hosts === "alerted") f.alerted = true;
    if (hosts === "new") f.new_host = true;
    return f;
  });
  const empty = $derived(Object.keys(filter).length === 0);

  // The form closes when the rule is in the list; a refused one stays to be put right.
  let sentWith = -1;
  function add(e: SubmitEvent) {
    e.preventDefault();
    if (empty || badPort || readOnly) return;
    sentWith = card.rules.length;
    actions.addKeepRule(filter, time);
  }
  function close() {
    adding = false;
    sentWith = -1;
    program = host = port = address = type = hosts = "";
    time = 0;
  }
  $effect(() => {
    if (sentWith >= 0 && card.rules.length > sentWith) close();
  });
</script>

<div class="card history">
  <h3>History</h3>
  {#each card.rows as r (r.label)}
    <div class="row"><span>{r.label}</span><span>{r.value}</span></div>
  {/each}

  {#if cleanup}
    <div class="cleanup" role="group" aria-label="Clean up">
      <label>Delete connections older than
        <select bind:value={age} onchange={count}>
          {#each AGES as [label, s] (s)}<option value={s}>{label}</option>{/each}
        </select>
      </label>
      <label class="check">
        <input type="checkbox" bind:checked={everything} onchange={count} /> Also what keep rules hold
      </label>
      <p class="note" aria-live="polite">{cleanup.text}</p>
      <div class="buttons">
        <button type="button" tabindex="-1" class="confirm" onmousedown={hold} disabled={!cleanup.any || readOnly}
          onclick={() => actions.cleanUp()}>Delete</button>
        <button type="button" tabindex="-1" onmousedown={hold} onclick={() => actions.cancelCleanup()}>Cancel</button>
      </div>
    </div>
  {:else}
    <div class="buttons">
      <button type="button" tabindex="-1" onmousedown={hold} disabled={readOnly} onclick={count}>Clean up now…</button>
    </div>
  {/if}
  <p class="note">Host and program totals, alerts and the audit log are not touched by a cleanup.</p>

  <h4>Keep longer</h4>
  {#if card.rules.length === 0}
    <p class="c-mut">No rules: everything goes after its time.</p>
  {:else}
    <ul class="rules" aria-label="Keep rules">
      {#each card.rules as r, i (`${r.id}-${i}`)}
        <li>
          <span class="what" title={r.text}>{r.text}</span>
          <span class="c-mut">{r.time}</span>
          {#if r.id > 0}
            <button type="button" tabindex="-1" class="clear" aria-label="Remove the rule for {r.text}" title="Remove" disabled={readOnly}
              onmousedown={hold} onclick={() => actions.removeKeepRule(r.id)}>✕</button>
          {:else}
            <span class="pill p-mut" title="Change it in the config">scribe.toml</span>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
  {#if adding}
    <form class="rule" aria-label="New keep rule" onsubmit={add}>
      <label>Program <input type="text" bind:value={program} placeholder="curl or /usr/bin/curl" spellcheck="false" /></label>
      <label>Host <input type="text" bind:value={host} placeholder="example.com and below" spellcheck="false" /></label>
      <label>Address <input type="text" bind:value={address} placeholder="192.0.2.0/24" spellcheck="false" /></label>
      <label>Port <input type="text" inputmode="numeric" bind:value={port} placeholder="any" aria-invalid={badPort} /></label>
      <label>Type
        <select bind:value={type}>
          <option value="">any</option>
          {#each card.types as [id, label] (id)}<option value={id}>{label}</option>{/each}
        </select>
      </label>
      <label>Hosts
        <select bind:value={hosts}>
          <option value="">any</option>
          <option value="alerted">that raised an alert</option>
          <option value="new">not on the baseline</option>
        </select>
      </label>
      <label>Keep
        <select bind:value={time}>
          {#each TIMES as [label, s] (s)}<option value={s}>{label}</option>{/each}
        </select>
      </label>
      <p class="note">Every field you fill in must match.{#if badPort} A port is a number from 1 to 65535.{/if}</p>
      <div class="buttons">
        <button type="submit" disabled={empty || badPort || readOnly}>Add</button>
        <button type="button" onclick={close}>Cancel</button>
      </div>
    </form>
  {:else}
    <div class="buttons">
      <button type="button" tabindex="-1" onmousedown={hold} disabled={readOnly} onclick={() => (adding = true)}>Add a rule…</button>
    </div>
  {/if}
</div>
