<script lang="ts">
  // The 5-line `top`-style summary (ui-spec 2.1); items past their limit turn amber or red
  // (2.6 item 5), and a trend line follows new/s (2.6 item 6).
  import type { Severity, Sink, Summary } from "./types";

  let { summary }: { summary: Summary | null } = $props();
  const dash = (s: string) => (s === "" ? "—" : s);
  const tone = (s: Severity, normal = "") => (s === "error" ? "c-err" : s === "warning" ? "c-warn" : normal);
  const sinkText = (s: Sink) => `${s.name ? s.name + " " : ""}${s.kind} ${s.health}${s.detail ? ` (${s.detail})` : ""}`;
</script>

<section class="topinfo" aria-label="Summary">
  {#if summary}
    {@const h = summary.header}
    {@const f = summary.flows}
    {@const o = summary.hosts}
    {@const s = summary.sensor}
    {@const t = summary.store}
    <div class="line">
      <b>scribe {h.version}</b> - {h.clock} up {h.uptime},
      <span class:c-acc={h.run_state === "hibernating"} class:c-ok={h.run_state === "running"}
        >{h.run_state}{h.run_detail ? ` ${h.run_detail}` : ""}</span
      >, mode <b class="mode-{h.mode}">{h.mode}</b>{#if h.learn_left}&nbsp;({h.learn_left} left){/if}, profile
      <b>{dash(h.profile)}</b>, refresh {h.refresh}{#if h.frozen}&nbsp;<b class="c-warn">FROZEN</b>{/if}
    </div>
    <div class="line">
      <span class="k">Flows:&nbsp;&nbsp;</span>{f.total} total, <b>{f.new_per_s}</b> new/s{#if f.new_trend}&nbsp;<span class="c-acc trend" aria-label="new flows per second, last polls">{f.new_trend}</span>{/if}, {f.payloads_per_s} payload/s,
      {f.dns_per_s} dns/s, <span class={tone(f.dropped_tone, "c-ok")}>{f.dropped}</span> dropped,
      <span class={tone(f.quic_tone)}>{f.quic_held}</span> quic held
    </div>
    <div class="line">
      <span class="k">Hosts:&nbsp;&nbsp;</span>{o.total} total, <span class={o.new === "0" ? "c-mut" : "c-warn"}>{o.new}</span> new,
      <span class={o.plaintext === "0" ? "c-mut" : "c-err"}>{o.plaintext}</span> plaintext, {o.unresolved} unresolved,
      <b class={o.alerts_critical ? "c-err" : "c-ok"}>{o.alerts_open}</b> alerts open, {o.alerts_acked} acked
    </div>
    <div class="line">
      <span class="k">Sensor:&nbsp;</span>{s.name} <span class={tone(s.tone, "c-ok")}>{s.health}</span
      >{#if s.attribution}, {s.attribution} attributed{/if}
    </div>
    <div class="line">
      <span class="k">Store:&nbsp;&nbsp;</span>{#each [t.state, ...t.sinks] as sink, i (i)}{i > 0 ? " · " : ""}<span
          class={tone(sink.tone)}>{sinkText(sink)}</span
        >{/each}{"\u00a0\u00a0"}<span class="k">Mods:</span>{#each t.modules as m (m.id)}{" "}<span class={tone(m.tone)}
          >{m.state === "running" ? m.id : `${m.id} ${m.state}`}</span
        >{:else}{" none"}{/each}
    </div>
  {:else}
    <div class="line c-mut">waiting for scribed's first status…</div>
  {/if}
</section>
