<script lang="ts">
  // The page area: the Overview, the lists (the host list with its drawer), Keys, module pages
  // and Settings (ui-spec 5). Everything comes from the view models; clicks send keys, rows or
  // the app's own buttons.
  import CleanupBox from "./CleanupBox.svelte";
  import Overview from "./Overview.svelte";
  import AlertDrawer from "./AlertDrawer.svelte";
  import HostDrawer from "./HostDrawer.svelte";
  import ModuleView from "./ModuleView.svelte";
  import KperfView from "./KperfView.svelte";
  import SettingsView from "./SettingsView.svelte";
  import DoctorView from "./DoctorView.svelte";
  import Chart from "./Chart.svelte";
  import ListChart from "./ListChart.svelte";
  import Strip from "./Strip.svelte";
  import { COLUMNS } from "./about";
  import { tip } from "./tip";
  import { MARK, reset, resize, width } from "./columns.svelte";
  import { programName } from "./path";
  import { prefs } from "./prefs.svelte";
  import type { Actions, AppInfo, Column, FilterButton, PageView, ProgramRow } from "./types";

  interface Props {
    page: PageView;
    info: AppInfo | null;
    onkey: (key: string) => void;
    onrow: (index: number) => void;
    /** A click on a sortable column header (ui-spec 2.6 item 4). */
    onsort: (value: string) => void;
    oncontrol: (name: string) => void;
    oninterfaces?: (names: string[]) => void;
    /** A filter button above a list, by its id. */
    onfilter?: (id: string) => void;
    onexport: () => void;
    onautostart: (on: boolean) => void;
    onrows: (rows: number) => void;
    /** The host list was scrolled: this row is on top now. Done when the app has drawn it. */
    onfirst?: (first: number) => Promise<void>;
    actions: Actions;
  }
  let { page, info, onkey, onrow, onsort, oncontrol, oninterfaces = () => {}, onfilter = () => {}, onexport, onautostart, onrows, onfirst = async () => {}, actions }: Props = $props();
  const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
  // ▸ / ▾ before a program or a domain (2.6 items 8–9): select its row, then → or ←. A click on
  // a row already selected would be Enter, so the row is clicked only when it isn't.
  const toggle = (e: MouseEvent, index: number, selected: boolean, open: boolean) => {
    e.stopPropagation();
    if (!selected) onrow(index);
    onkey(open ? "ArrowLeft" : "ArrowRight");
  };
  // The Alerts table's columns (fixed: the view model has no header for them).
  const ALERT_COLUMNS: Column[] = ["when", "host", "reason", "process"].map((id) => ({
    id,
    label: id,
    sort: null,
    sorted: null,
    numeric: false,
  }));
  // The selected program, for Keep history.
  const chosen = $derived(page.page === "programs" ? page.rows.find((r) => r.selected) : undefined);

  // Beside the host details the names give way, so the last 24 hours keep their newest cells.
  const columnWidth = (table: string, id: string) =>
    page.page === "hosts" && page.detail !== null && id === "name" ? Math.min(150, width(table, id)) : width(table, id);
  const ariaSort = (c: Column) => (c.sorted === "asc" ? "ascending" : c.sorted === "desc" ? "descending" : undefined);

  // Host rows that fit: the list's height under its header over one row's, as drawn (the webviews
  // differ by a pixel per row); before there are any, CSS --row: 30 px at 100 % text.
  let listHeight = $state(0);
  let list = $state<HTMLElement>();
  const drawn = $derived(page.page === "hosts" ? page.rows.length : 0);
  $effect(() => {
    const row = (30 * prefs.scale) / 100;
    if (page.page !== "hosts" || listHeight <= 0) return;
    const body = drawn > 0 ? (list?.querySelector("tbody")?.getBoundingClientRect().height ?? 0) : 0;
    const head = list?.querySelector("thead")?.getBoundingClientRect().height || row;
    rowHeight = body > 0 ? body / drawn : row;
    fits = Math.max(1, Math.floor((listHeight - head + 0.5) / rowHeight));
    onrows(fits);
  });

  // The host list holds only the rows on screen, so its table is pinned to the top of a box as tall
  // as the whole list: the web view scrolls that box (wheel, gestures, scroll bar), and the app
  // answers with the rows for the place it was scrolled to. When the list moves on its own (keys,
  // another order), the box follows. The height goes through the style object: the CSP allows no
  // inline styles.
  let rowHeight = $state(30);
  let fits = $state(1);
  let sizer = $state<HTMLElement>();
  let scrolls = $state(0);
  let asked = 0;
  const lastTop = $derived(page.page === "hosts" ? Math.max(0, (page.total ?? 0) - fits) : 0);
  // Within the list: macOS scrolls past both ends and springs back.
  const top = () => Math.min(lastTop, Math.max(0, Math.floor(((list?.scrollTop ?? 0) + 1) / rowHeight)));
  const onscroll = async () => {
    if (page.page !== "hosts" || top() === asked) return;
    asked = top();
    scrolls += 1;
    await onfirst(asked);
    scrolls -= 1;
  };
  $effect(() => {
    if (page.page !== "hosts" || !list || !sizer) return;
    sizer.style.height = `${listHeight + lastTop * rowHeight}px`;
    if (scrolls > 0 || top() === page.first) return;
    asked = page.first;
    list.scrollTop = page.first * rowHeight;
  });

  // The selected row stays in sight: the list scrolls to it when the selection moves (keys, a
  // program opened again), never when a refresh redraws the page, so scrolling by hand holds.
  const selected = $derived.by(() => {
    // The app itself keeps the selected host among the rows it sends.
    if (page.page === "hosts") return -1;
    if (page.page === "alerts") return page.rows.findIndex((r) => r.selected);
    if (page.page !== "programs") return -1;
    for (const r of page.rows) {
      if (r.selected) return r.index;
      const host = r.tree.find((h) => h.selected);
      if (host) return host.index;
    }
    return -1;
  });
  // Acknowledge acts on the marked alerts (one confirmation), else on the selected one.
  const canAcknowledge = $derived(
    page.page === "alerts" && (page.marked > 0 || page.rows.some((r) => r.selected && (!r.acknowledged || r.muted !== null))),
  );
  const allMarked = $derived(page.page === "alerts" && page.rows.length > 0 && page.rows.every((r) => r.marked));

  // Where Programs was scrolled to, for the way back from a program's hosts. Only when the page
  // opens: at a refresh the last place known may be older than a scroll just made.
  let programsTop = 0;
  const onPrograms = $derived(page.page === "programs");
  $effect(() => {
    if (list && onPrograms) list.scrollTop = programsTop;
  });
  $effect(() => {
    if (selected >= 0) list?.querySelector("tr.sel")?.scrollIntoView?.({ block: "nearest" });
  });
  // Programs whose trend is opened under their row (the ⤢ next to the trend line).
  let trends = $state<string[]>([]);
  const toggleTrend = (e: MouseEvent, path: string) => {
    e.stopPropagation();
    trends = trends.includes(path) ? trends.filter((p) => p !== path) : [...trends, path];
  };
  // Its hours while the list shows 24-hour strips, else its last refreshes.
  const trendChart = (row: ProgramRow, day: boolean) => {
    const values = day ? row.day_values : row.trend_values;
    return {
      window: day ? "24 h" : `${values.length} refreshes`,
      sparkline: row.trend,
      values,
      total: values.reduce((a, b) => a + b, 0).toLocaleString("en"),
    };
  };
  const titles: Record<string, string> = {
    keys: "Keys",
    overview: "Overview",
    hosts: "Hosts",
    host_detail: "Host",
    alerts: "Alerts",
    programs: "Programs",
    module: "Module",
    kperf: "kperf",
    settings: "Settings",
    doctor: "Doctor",
  };

  // The type the hosts are filtered by, or Any type.
  const typeOn = $derived(page.page === "hosts" ? page.types.find((t) => t.on) : undefined);
</script>

<!-- A list's header from the view model: the sorted column carries its arrow, a click on a
     sortable one sorts by it (the sorted one turns the order over). Columns keep their widths
     (columns.svelte.ts): a header's right edge drags, a double click there resets it; the last
     column takes what is left. -->
{#snippet head(columns: Column[], table: string)}
  <!-- The width attribute, not a style: the CSP allows no inline styles. -->
  <colgroup>
    <col width={MARK} />
    {#each columns as c, i (c.id)}
      <col width={i < columns.length - 1 ? columnWidth(table, c.id) : undefined} />
    {/each}
  </colgroup>
  <thead>
    <tr>
      <th class="mark" aria-label="Marked"></th>
      {#each columns as c, i (c.id)}
        <th class:num={c.numeric} aria-sort={ariaSort(c)}>
          {#if c.sort !== null}
            {@const value = c.sort}
            <button type="button" tabindex="-1" class="th" class:sorted={c.sorted !== null}
              onmousedown={(e) => e.preventDefault()} onclick={() => onsort(value)} {...tip(COLUMNS[c.id])}>{cap(c.label)}</button>
          {:else}<span {...tip(COLUMNS[c.id])}>{cap(c.label)}</span>{/if}
          {#if i < columns.length - 1}
            <span class="grip" data-column={c.id} aria-hidden="true" onpointerdown={(e) => resize(e, table, c.id)}
              ondblclick={() => reset(table, c.id)}></span>
          {/if}
        </th>
      {/each}
    </tr>
  </thead>
{/snippet}

<!-- The filter buttons above a list (Active / New / Flagged / All …): one click applies. -->
<!-- A button that does what `key` does. -->
{#snippet act(label: string, key: string, disabled: boolean)}
  <button type="button" tabindex="-1" title="Key: {key === 'Escape' ? 'Esc' : key}" {disabled} onmousedown={(e) => e.preventDefault()}
    onclick={() => onkey(key)}>{label}</button>
{/snippet}

<!-- A list's search: what is being typed, or the button that starts it, and the ✕ of the one on. -->
{#snippet search(editing: string | null, on: string | null, label: string)}
  {#if editing !== null}<span class="search">/ {editing}▏</span>{:else}
    <button type="button" tabindex="-1" class="searchbtn" title="Key: /" onmousedown={(e) => e.preventDefault()}
      onclick={() => onkey("/")}>{label}…</button>
  {/if}
  {#if on}{@render chip(`“${on}”`, "", "Clear the search", () => actions.clearSearch())}{/if}
{/snippet}

{#snippet filters(list: FilterButton[], label: string)}
  <div class="filters" role="group" aria-label="{label} filter">
    {#each list as f (f.id)}
      <button type="button" tabindex="-1" aria-pressed={f.on} class:on={f.on} title={f.clear ? `Click to take this filter away (key: ${f.keys})` : `Keys: ${f.keys}`}
        onmousedown={(e) => e.preventDefault()} onclick={() => onfilter(f.clear ?? f.id)}>{f.label}{#if f.clear}<span class="takeoff" aria-hidden="true">✕</span>{/if}</button>
    {/each}
  </div>
{/snippet}

<!-- Something that narrows or holds the list, by the title, with the ✕ that ends it. -->
{#snippet chip(text: string, hint: string, close: string, end: () => void)}
  <span class="chip" title={hint}><span>{text}</span><button type="button" tabindex="-1" aria-label={close} title={close}
    onmousedown={(e) => e.preventDefault()} onclick={end}>✕</button></span>
{/snippet}

<!-- The cells after the name in the security and quality column sets (`v`, 2.6 item 10),
     each lined up as its column says. -->
{#snippet cells(columns: Column[], values: string[])}
  {#each values as v, i (i)}
    <td class:num={columns[i + 1]?.numeric}>{v}</td>
  {/each}
{/snippet}

<!-- Rows are clicked with the mouse; the keyboard moves the selection through scribe's keys
     (j k ↑ ↓ Enter), so rows take no focus of their own. -->
<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
{#if page.page === "overview"}
  <Overview {page} {onrow} {onkey} />
{:else if page.page === "module"}
  <ModuleView {page} {actions} />
{:else if page.page === "kperf"}
  <KperfView {page} {onrow} {actions} />
{:else if page.page === "settings"}
  <SettingsView {page} {info} {onkey} {oncontrol} {oninterfaces} {onexport} {onautostart} {actions} />
{:else if page.page === "doctor"}
  <DoctorView {page} />
{:else}
<section class="page" class:with-drawer={(page.page === "hosts" || page.page === "alerts") && page.detail !== null} aria-label={titles[page.page]}>
  {#if page.page === "hosts"}
    <div class="listpane">
    <h2>
      Hosts{#if page.total !== null}<span class="pill p-mut">{page.total}</span>{/if}
      {#if page.marked > 0}{@render chip(`${page.marked} marked`, "", "Unmark all (U)", () => onkey("U"))}{/if}
      {#if page.following}{@render chip(`following ${page.following}`, "", "Stop following (F)", () => onkey("F"))}{/if}
      {#if page.back}
        <button type="button" tabindex="-1" class="back" aria-label="Back to {page.back_to}" title="Back to {page.back_to} (Backspace)"
          onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Backspace")}>←</button>
      {/if}
      {#if page.process}
        {@render chip(`program: ${programName(page.process)}`, page.process, "Show every program's hosts", () => actions.clearProcess())}
      {/if}
      {@render search(page.editing, page.search, "Search hosts")}
    </h2>
    <div class="filterrow">
      {@render filters(page.filters, "Hosts")}
      <select class="typepick" class:on={!!typeOn?.clear} aria-label="Type" title="Key: t" tabindex="-1" value={typeOn?.id}
        onchange={(e) => {
          onfilter(e.currentTarget.value);
          // The keyboard goes back to the list.
          e.currentTarget.blur();
        }}>
        {#each page.types as t (t.id)}<option value={t.id}>{t.label}</option>{/each}
      </select>
      {#if typeOn?.clear}
        <button type="button" tabindex="-1" class="typeoff" aria-label="Show every type" title="Show every type"
          onmousedown={(e) => e.preventDefault()} onclick={() => onfilter(typeOn?.clear ?? "")}>✕</button>
      {/if}
      <button type="button" tabindex="-1" class="typepick" class:on={page.domains} aria-pressed={page.domains}
        title={page.domains ? "Show single hosts again (key: g)" : "Fold hosts under their domain (key: g)"}
        onmousedown={(e) => e.preventDefault()} onclick={() => onfilter(page.domains ? "hosts:hosts" : "hosts:domains")}
        >By domain{#if page.domains}<span class="takeoff" aria-hidden="true">✕</span>{/if}</button>
    </div>
    {#if page.day && page.rows.length > 0}<ListChart chart={page.chart} />{/if}
    <div class="list window" bind:this={list} bind:clientHeight={listHeight} {onscroll}>
      {#if page.empty}
        <p class="empty">{page.empty}</p>
      {:else if page.total === null}
        <p class="empty">no host list yet</p>
      {:else}
        <div bind:this={sizer}><div class="pin">
        <table class="fixed" class:typed={page.columns[1]?.id === "type"}>
          {@render head(page.columns, "hosts")}
          <tbody>
            {#each page.rows as row, i (page.first + i)}
              {#if row}
                <tr class="click" class:sel={row.selected} class:marked={row.marked} onclick={() => onrow(row.index)}>
                  <td class="mark">{row.marked ? "●" : ""}</td>
                  <td class="name" class:member={row.depth > 0}>
                    {#if row.group !== null}<button class="disclose" aria-expanded={row.open} aria-label={row.open ? `Close ${row.name}` : `Open ${row.name}`} onclick={(e) => toggle(e, row.index, row.selected, row.open)}>{row.open ? "▾" : "▸"}</button>{/if}{row.name}{#if row.group !== null}<span class="pill p-mut">{row.group} hosts</span>{/if}
                  </td>
                  {#if page.column_set !== "traffic"}
                    {@render cells(page.columns, row.cells)}
                  {:else}
                  <td title={row.types}>{row.types}</td>
                  <td class="num">{page.per_second ? row.conns_rate : row.conns}</td>
                  <td class="num">{page.per_second ? row.sent_rate : row.sent}</td>
                  <td>{row.last}</td>
                  <td class:c-err={row.plaintext}>{row.security}</td>
                  <td class="trend c-acc">{#if page.day}<Strip levels={row.day} values={row.day_values} />{:else}{row.trend}{/if}</td>
                  <td>
                    {#if row.new}<span class="pill p-warn">new</span>{/if}
                    {#if row.alerted}<span class="pill p-err">alert</span>{/if}
                  </td>
                  {/if}
                </tr>
              {:else}
                <tr><td colspan={page.columns.length + 1} class="c-mut">…</td></tr>
              {/if}
            {/each}
          </tbody>
        </table>
        </div></div>
      {/if}
    </div>
    <p class="foot">{page.footer}</p>
    </div>
    {#if page.detail}<HostDrawer d={page.detail} {onkey} onkeep={() => actions.keepHistory()} docked />{/if}
  {:else if page.page === "alerts"}
    <div class="listpane">
    <h2>Alerts<span class="pill p-err">{page.open} open</span><span class="pill p-mut">{page.acknowledged} acked</span>{#if page.marked > 0}{@render chip(`${page.marked} marked`, "", "Unmark all (U)", () => onkey("U"))}{/if}</h2>
    <div class="listbar">
      {@render filters(page.filters, "Alerts")}
      {#if page.muting.length > 0}
        <span class="ask" role="group" aria-label="Mute for how long">
          <span>Mute {page.marked > 0 ? `${page.marked} marked` : ""} for</span>
          {#each page.muting as m (m.key)}{@render act(m.label, m.key, false)}{/each}
          {@render act("Cancel", "Escape", false)}
        </span>
      {:else}
        {@render act(page.marked > 0 ? `Acknowledge ${page.marked} marked` : "Acknowledge", "a", !canAcknowledge)}
        {@render act("Mute…", "M", !canAcknowledge)}
        {@render act("Add to baseline", "b", page.rows.length === 0)}
        {@render act(page.detail ? "Hide details" : "Details", "D", page.rows.length === 0)}
        {@render act("Show host", "Enter", page.rows.length === 0)}
        {@render act("Show program", "p", page.rows.length === 0)}
        {@render act(allMarked ? "Unmark all" : "Mark all", "A", page.rows.length === 0)}
        {#if page.can_clean_up && !page.cleanup}
          <button type="button" tabindex="-1" onmousedown={(e) => e.preventDefault()}
            onclick={() => actions.previewCleanup(true, 3 * 86_400, false)}>Clean up…</button>
        {/if}
      {/if}
    </div>
    {#if page.cleanup}<CleanupBox cleanup={page.cleanup} {actions} />{/if}
    {#if page.empty}
      <p class="empty">{page.empty}</p>
    {:else}
      <div class="list scrolls" bind:this={list}>
      <table class="fixed">
        {@render head(ALERT_COLUMNS, "alerts")}
        <tbody>
          {#each page.rows as row, i (row.id)}
            <tr class="click" class:sel={row.selected} class:acked={row.acknowledged} class:marked={row.marked} onclick={() => onrow(i)}>
              <td class="mark"><button type="button" tabindex="-1" class="markbox" aria-pressed={row.marked} aria-label="Mark the alert for {row.host}"
                title={row.marked ? "Take the mark away (Space)" : "Mark (Space)"} onmousedown={(e) => e.preventDefault()}
                onclick={(e) => { e.stopPropagation(); actions.markAlert(row.id); }}>{row.marked ? "●" : "○"}</button></td>
              <td>{row.when}</td>
              <td>{row.acknowledged && !row.muted ? "✓ " : ""}{row.host}{#if row.muted}<span class="pill p-mut muted">muted {row.muted}</span>{/if}</td>
              <td><span class="pill {row.reason === 'plaintext' || row.reason === 'raw_ip' ? 'p-err' : 'p-warn'}">{row.reason}</span></td>
              <td class="mono">{row.process}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      </div>
    {/if}
    <p class="foot">{page.footer}</p>
    </div>
    {#if page.detail}<AlertDrawer d={page.detail} {onkey} />{/if}
  {:else if page.page === "programs"}
    <h2>Programs{#if page.back}
      <button type="button" tabindex="-1" class="back" aria-label="Back to Alerts" title="Back to Alerts (Backspace)"
        onmousedown={(e) => e.preventDefault()} onclick={() => onkey("Backspace")}>←</button>
    {/if}{#if page.total !== null}<span class="pill p-mut">{page.total}</span>{/if}{#if page.following}{@render chip("following", "", "Stop following (F)", () => onkey("F"))}{/if}
      {@render search(page.editing, page.search, "Search programs")}</h2>
    <div class="listbar">
      {@render filters(page.filters, "Programs")}
      {#if page.can_keep}
        <button type="button" tabindex="-1" aria-pressed={page.kept !== null} disabled={!chosen || page.kept?.id === 0} onmousedown={(e) => e.preventDefault()}
          onclick={() => actions.keepHistory()}
          title={page.kept?.id === 0 ? "Kept by a rule in scribe.toml" : page.kept ? "Click to stop keeping it" : `Keep the connections of ${chosen?.path ?? "the selected program"} when older history is deleted`}>{page.kept && chosen ? `✓ History of ${chosen.name} kept ${page.kept.time}` : chosen ? `Keep history of ${chosen.name}` : "Keep history"}</button>
      {/if}
    </div>
    {#if page.day && page.rows.length > 0}<ListChart chart={page.chart} />{/if}
    {#if page.loading}
      <p class="empty">loading…</p>
    {:else if page.empty}
      <p class="empty">{page.empty}</p>
    {:else}
      <div class="list scrolls" bind:this={list} onscroll={(e) => (programsTop = e.currentTarget.scrollTop)}>
      <table class="fixed">
        {@render head(page.columns, "programs")}
        <tbody>
          {#each page.rows as row (row.path)}
            <tr class="click" class:sel={row.selected} onclick={() => onrow(row.index)}>
              <td class="mark"></td>
              <td title={row.path}><button class="disclose" aria-expanded={row.open} aria-label={row.open ? `Close the hosts of ${row.name}` : `Open the hosts of ${row.name}`} onclick={(e) => toggle(e, row.index, row.selected, row.open)}>{row.open ? "▾" : "▸"}</button>{row.name}</td>
              {#if page.column_set !== "traffic"}
                {@render cells(page.columns, row.cells)}
              {:else}
              <td class="num">{row.hosts}</td>
              <td class="num">{page.per_second ? row.conns_rate : row.conns}</td>
              <td class="num">{page.per_second ? row.sent_rate : row.sent}</td>
              <td class:c-warn={row.has_new}>{row.new_hosts}</td>
              <td>{row.last}</td>
              <td class="trend c-acc" class:opens={page.day}>{#if page.day}<Strip levels={row.day} values={row.day_values} />{:else}{row.trend}{/if}<button type="button" tabindex="-1" class="expand"
                aria-expanded={trends.includes(row.path)} aria-label={trends.includes(row.path) ? `Close the trend of ${row.name}` : `Open the trend of ${row.name}`}
                title="Trend" onmousedown={(e) => e.preventDefault()} onclick={(e) => toggleTrend(e, row.path)}>{trends.includes(row.path) ? "⤡" : "⤢"}</button></td>
              {/if}
            </tr>
            {#if trends.includes(row.path)}
              <tr class="trendrow"><td class="mark"></td><td colspan={page.columns.length}>
                <Chart chart={trendChart(row, page.day)} label="Connections per {page.day ? 'hour' : 'refresh'} of {row.name}" />
              </td></tr>
            {/if}
            {#if row.open && row.tree_loading}
              <tr class="tree-note"><td class="mark"></td><td colspan={page.columns.length} class="member c-mut">loading…</td></tr>
            {/if}
            {#each row.tree as host (host.name)}
              <tr class="click tree" class:sel={host.selected} onclick={() => onrow(host.index)}>
                <td class="mark"></td>
                <td class="member">{host.name}</td>
                {#if page.column_set !== "traffic"}
                  {@render cells(page.columns, host.cells)}
                {:else}
                <td class="num"></td>
                <td class="num">{page.per_second ? host.conns_rate : host.conns}</td>
                <td class="num">{page.per_second ? host.sent_rate : host.sent}</td>
                <td>
                  {#if host.new}<span class="pill p-warn">new</span>{/if}
                  {#if host.alerted}<span class="pill p-err">alert</span>{/if}
                </td>
                <td>{host.last}</td>
                <td class="trend c-acc" class:opens={page.day}>{#if page.day}<Strip levels={host.day} values={host.day_values} />{:else}{host.trend}{/if}</td>
                {/if}
              </tr>
            {/each}
            {#if row.tree_more}
              <tr class="tree-note"><td class="mark"></td><td colspan={page.columns.length} class="member c-mut">{row.tree_more}</td></tr>
            {/if}
          {/each}
        </tbody>
      </table>
      </div>
    {/if}
    <p class="foot">{page.footer}</p>
  {:else if page.page === "keys"}
    <h2>Keys</h2>
    <table class="keys">
      <thead><tr><th>Key</th><th>Switch</th><th>Values</th><th>Now</th></tr></thead>
      <tbody>
        {#each page.switches as sw (sw.key)}
          <tr><td><kbd>{sw.key}</kbd></td><td>{sw.label}</td><td>{sw.values.join(" / ")}</td><td><b>{sw.current}</b></td></tr>
        {/each}
      </tbody>
    </table>
    <table class="keys">
      <tbody>
        {#each page.keys as [k, what] (k)}
          <tr><td><kbd>{k}</kbd></td><td colspan="3">{what}</td></tr>
        {/each}
      </tbody>
    </table>
  {:else if page.page === "host_detail"}
    <!-- The terminal's form; the desktop gets the drawer beside the list instead. -->
    <HostDrawer d={page} {onkey} />
  {/if}
</section>
{/if}
