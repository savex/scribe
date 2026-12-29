# Kernel metrics module (`kperf`) — draft spec

**Status:** steps 1, 2, 3a and 3 done 2026-12-15; step 4 (`ProbeHost`) done 2026-12-15 (kernel matrix green), the macOS root helper in step 12; step 5 (reading metrics back) done 2026-12-16 (CI green), step 6 (health checks) done 2026-12-16 (CI green), step 4b (perf events) done 2026-12-16 (CI green), its cgroup counters done 2026-12-16 (CI green), step 7's live view done 2026-12-16 (CI green), step 8's captures done 2026-12-16 (CI green), step 9's `cpu`, `mem` and `disk` done 2026-12-16 (CI green), step 10's kernel probes done 2026-12-16 (CI green on the kernel matrix), step 11's summary done 2026-12-16 (CI green; the TUI and desktop pages come with phase 16), step 12's macOS root helper for `tcpstat` done 2026-12-16 (root test passed locally) and step 13's tests (section 9's smoke and scenario tests, `scribe-load --kperf`) done 2026-12-17 (sections and `off` / `demand` / `log` were already there from step 1); the manual PMU check (question 6) and the root load run on Linux done 2026-12-18, **phase 15 done** (multiplexing fix in section 13) (`crates/module-kperf`; what was found and decided is in section 13). Draft (2026-12-01), plan phase 15. Every value here is **Proposed** until the phase starts;
the open questions were answered on 2026-12-14 (section 11). Section 12 (sections from the perf-tools
map, live / logged / capture modes, summary page) was accepted on 2026-12-14 and takes precedence
over sections 1–3 where they differ.
Supersedes the short example in [specs.md](specs.md) 7.4.8.

## 1. Purpose

scribe already knows *who* talks to *which host*. `kperf` adds *how well*: connection quality per
remote host (handshake time, retransmissions, DNS response time) and a few system-wide network and
scheduler counters, so a user can tell "this app is slow because that host is slow or lossy" from
"this computer is overloaded".

It is a `Source` module ([specs.md](specs.md) 7.4): it emits `MetricSample`s (`kperf.<name>`,
labels, value) that go to every sink taking `metric` events. It never alerts by itself (section 8).

Out of scope: per-packet tracing, bandwidth accounting per flow (byte counts already come with
flow closes), sampling profilers, tracing arbitrary kernel functions, anything needing a kernel
driver or a private Apple API. Disk, memory, file-system, system-call and CPU sections were added on
2026-12-14 (section 12), off or on demand by default.

## 2. What each system offers

Three tiers, by what they cost to collect.

### 2.1 Tier 1: system-wide counters (unprivileged, every system)

Read on each `tick` from OS tables; emitted as **rates per second** over the last interval (the
module keeps the previous raw value; a counter going backwards, e.g. after a reset, skips one sample).

| Metric | Linux | macOS | Windows |
|---|---|---|---|
| `kperf.tcp_out_segs` | `/proc/net/snmp` Tcp `OutSegs` | `sysctl net.inet.tcp.stats` `tcps_sndtotal` | `GetTcpStatisticsEx2` `dwOutSegs` |
| `kperf.tcp_retrans_segs` | Tcp `RetransSegs` | `tcps_sndrexmitpack` | `dwRetransSegs` |
| `kperf.tcp_retrans_ratio` | derived: retrans / out (0–1) | same | same |
| `kperf.tcp_connect_fails` | Tcp `AttemptFails` | `tcps_conndrops` | `dwAttemptFails` |
| `kperf.tcp_resets_out` | Tcp `OutRsts` | `tcps_sndrst`? (to check) | `dwEstabResets` |
| `kperf.tcp_timeouts` | `/proc/net/netstat` TcpExt `TCPTimeouts` | `tcps_rexmttimeo` | — |
| `kperf.udp_rcvbuf_errors` | Udp `RcvbufErrors` | `udps_fullsock` | `GetUdpStatisticsEx2` `dwInErrors` |
| `kperf.if_bytes_out` / `_in` `{iface}` | `/proc/net/dev` | `getifaddrs` `if_data` | `GetIfTable2` |
| `kperf.if_errors` / `_drops` `{iface, dir}` | `/proc/net/dev` | `if_data` `ierrors` / `iqdrops` | `GetIfTable2` `InErrors` / `InDiscards` |
| `kperf.cpu_pressure` | `/proc/pressure/cpu` `some avg10` (%) | — | — |
| `kperf.load` | `/proc/loadavg` 1 min | `sysctl vm.loadavg` | PDH `\System\Processor Queue Length` |

Interfaces: only those up and not loopback; at most 16 (`max_interfaces`). Tier 1 is cheap (a few
file reads or syscalls per tick) and is what `kperf` does when nothing else is enabled.

### 2.2 Tier 2: per-host connection quality (scribe's own data)

What makes `kperf` more than `netstat -s`: metrics labelled with the **remote host as scribe
names it** (SNI / DNS / IP, same key as `scribe hosts`), so they line up with everything else.

| Metric | Source | Systems |
|---|---|---|
| `kperf.connect_rtt_ms {host}` | Time from the client's SYN to the server's SYN-ACK, seen by the packet path (pcap flow tracker, Linux socket filter: both already keep incoming SYN-ACKs) | all, whenever packets are seen (pcap / eBPF / ETW with Npcap) |
| `kperf.connect_rtt_ms {host}` (no packets) | Linux eBPF `sock:inet_sock_set_state` SYN_SENT → ESTABLISHED; Windows ETW Kernel-Network connect (12 / 28) — has no handshake time, so none | Linux eBPF |
| `kperf.dns_ms {resolver}` | Plain DNS query → response time, matched by resolver, port and DNS id in the flow tracker | all with packets; not for encrypted DNS (see the `encdns` module) |
| `kperf.retrans {host}` | Retransmitted segments per remote host: Linux eBPF tracepoint `tcp:tcp_retransmit_skb` (has the 4-tuple); else `sock_diag` `tcp_info.tcpi_total_retrans` at close; Windows Kernel-Network retransmit events (ids 14 / 30, confirmed first: section 11, question 5). macOS `net.inet.tcp.pcblist_n` (`xtcpcb_n`) is **later** (question 4) | Linux, Windows |
| `kperf.srtt_ms {host}` | Smoothed RTT of open connections: Linux `sock_diag` `tcp_info.tcpi_rtt` (no privileges needed for the caller's own namespace). macOS (`xtcpcb_n` `t_srtt`) and Windows (`GetPerTcpConnectionEStats` needs Administrators) are **later** (questions 2 and 4) | Linux |

Aggregation: per interval and host, the module emits `count`, `p50`, `p90` and `max` as separate
series of one metric with a `stat` label (`kperf.connect_rtt_ms {host, stat = "p50"}` …, decided
in step 2, section 13), not every sample. **Cardinality cap:** only the
`top_hosts` (default 20) hosts with the most connections in the interval get their own label;
the rest go under `host = "(other)"`. With the default 60 s interval: 20 hosts × ~4 metrics × 4
statistics ≈ 320 series → about 460,000 samples a day at most; most intervals see far fewer hosts.

Process labels are off by default (`by_process = false`); on, the key is host + process path and
the cap applies to the pairs.

### 2.3 Tier 3: scheduler latency (Linux, privileged)

`kperf.runq_latency_us` — time from a task's wakeup to running, as a log2 histogram (buckets
`le` = 1, 2, 4 … 65,536 µs, emitted as cumulative counts per interval, plus `p50` / `p99`).
eBPF on `tp_btf/sched_wakeup`, `sched_wakeup_new`, `sched_switch` (the classic `runqlat`), loaded
through `ProbeHost` (section 4). Optional `{pid}` filter for scribed's own threads only
(`runq_scope = "scribed"`), cheap enough to leave on, or `"all"`.

macOS and Windows have no supported equivalent: Tier 1 `load` stands in.

### 2.4 Linux perf events (`perf_event_open`)

Linux's performance-counter interface counts events in the kernel without eBPF programs. Checked
on 2026-12-01 in the Linux build container (kernel 6.18, arm64 VM under Apple's `container`,
`perf_event_paranoid = 2`) with a small C probe, as root, as `nobody` and as `nobody` with only
`CAP_PERFMON`:

| Event | root | `nobody` | `nobody` + `CAP_PERFMON` |
|---|---|---|---|
| Hardware (cycles, instructions) | no PMU in the VM (`ENOENT`) | denied | no PMU (`ENOENT`) |
| Software, own process, user time only (`exclude_kernel`) | ok | **ok** | ok |
| Software, own process, with kernel time | ok | denied (paranoid 2) | ok |
| Software, system-wide per CPU (context switches, migrations) | ok | denied | **ok** |
| Tracepoint counts (`skb:kfree_skb`, `tcp:tcp_retransmit_skb`, `sched:sched_switch`) | ok | denied | **ok** — once the tracepoint id is known; `tracefs` itself isn't readable without root |

PMUs listed in that VM: `software`, `tracepoint`, `kprobe`, `uprobe`, `breakpoint`; no `cpu` /
`armv8_pmuv3`. Hardware counters exist on bare metal and on VMs with a virtual PMU (KVM `-cpu host`,
some larger cloud instance types); GitHub's hosted runners are not checked (open question 6).

What `kperf` can take from it:

| Metric | Event | Needs | Adds over tiers 1–3 |
|---|---|---|---|
| `kperf.ctx_switches`, `kperf.cpu_migrations` (rate, system) | software, per CPU | `CAP_PERFMON` | cheap scheduler pressure signal next to `runq_latency_us` |
| `kperf.skb_drops` (rate, system) | tracepoint `skb:kfree_skb` count | `CAP_PERFMON` + id read as root | packets the kernel dropped; `consume_skb` is the normal free, so this counts drops (plus some `NOT_SPECIFIED` frees). **By reason** (5.17+ `reason` field) needs an eBPF probe instead: `skb_drop` in `ProbeHost`, `{reason}` label, top 10 reasons |
| `kperf.self_task_clock_ms`, `kperf.self_ctx_switches`, `kperf.self_page_faults` | software, own process | nothing (user time) or `CAP_PERFMON` (with kernel time) | scribed's own cost, checked against the NFR CPU target |
| `kperf.ipc`, `kperf.cache_miss_ratio`, `kperf.branch_miss_ratio` (system or scribed) | hardware: cycles, instructions, cache references / misses, branches / misses | `CAP_PERFMON` and a PMU | CPU efficiency; on a host without a PMU the series are absent and `scribe kperf status` says `no PMU` |
| per-service counters `{cgroup}` | any of the above with `PERF_FLAG_PID_CGROUP` | `CAP_PERFMON` | cost per systemd service on servers; opt-in list `perf_cgroups` |

Tracepoint **counting** of `tcp:tcp_retransmit_skb` adds nothing over `RetransSegs` (tier 1) and
has no 4-tuple; per-host retransmits stay with eBPF / `sock_diag` (tier 2).

Mechanics:

- **Who opens:** the privileges keeper (it already keeps `CAP_PERFMON` for the eBPF sensor) opens
  the counters, and scribed reads the tracepoint ids from `tracefs` while still root at start (ids
  stay fixed until reboot). The descriptors go to the module like `ProbeHost` maps; reading a
  counter needs no capability. Self counters need nothing and work with the pcap sensor too.
- **Per CPU:** system-wide counting is one descriptor per CPU per event, grouped
  (`PERF_FORMAT_GROUP`) so one `read` per CPU per tick returns every event; 64 CPUs × 6 events =
  384 descriptors. CPUs coming online are opened on the next tick, ones going away (`ENODEV`) closed.
- **Multiplexing:** with more hardware events than counters the kernel time-shares them; values are
  scaled by `time_enabled / time_running` and a sample is dropped when `time_running` is under 10 %.
- **Rates:** counters are cumulative; emitted as per-second rates like tier 1.
- **Kernel settings:** works at the default `perf_event_paranoid = 2` with `CAP_PERFMON`. Debian and
  Ubuntu kernels add stricter levels (3, 4); whether `CAP_PERFMON` still passes there is open
  question 7. `kernel.perf_cpu_time_max_percent` only limits sampling, which `kperf` doesn't use
  (counting mode only, no sampling, no ring buffers).
- **Crate:** `perf-event-open-sys` 7.1.0 (raw bindings: the `perf_event_attr` layout and constants)
  with the syscall through `libc`, about 250 lines in the module. The higher-level `perf-event2`
  0.7.4 doesn't help with handing descriptors from the keeper. Neither declares a `rust-version`;
  check against the 1.89 minimum before adding.

Config (adds to section 3.1):

```toml
perf = false                 # Linux: software and tracepoint counters, scribed's own counters
perf_hardware = "auto"       # "auto" (when a PMU exists) | "off"
perf_cgroups = []            # e.g. ["system.slice/nginx.service"]
```

## 3. Module shape

| Item | Value |
|---|---|
| Crate | `crates/module-kperf` (`scribe-module-kperf`), feature `kperf` on `scribe-daemon`, built by default since 2026-12-29, off until enabled |
| Traits | `Module` + `Source` (tick = `interval`) for tiers 1 and 3; `FlowHook` for tier 2 (reads flow timing fields, section 5) |
| Manifest | metrics listed in full (`kperf.tcp_retrans_segs` …); no records; `needs.privileges = [Probe("runqlat"), Probe("tcp_retransmit")]` only when tier 3 / eBPF retransmits are enabled |
| State | none needed across restarts (counters restart from the next tick) |
| Pause / resume | hibernation stops ticks and probes; the first tick after waking only re-reads the baselines |
| Health | `ModuleHealth` warning when a source fails (e.g. `/proc/pressure` missing on old kernels), never fatal |

### 3.1 Config (`[modules.kperf]`)

```toml
[modules.kperf]
interval = "60s"        # 10s–1h; tick and aggregation window (live reload)
counters = true         # tier 1
hosts = true            # tier 2
top_hosts = 20          # 1–200; others are "(other)"
by_process = false      # label tier 2 with the process path too
max_interfaces = 16
runq = false            # tier 3, Linux with the eBPF sensor only; needs restart
runq_scope = "scribed"  # "scribed" | "all"
# perf, perf_hardware, perf_cgroups: section 2.4
```

`counters`, `runq` and `perf` are replaced by the per-section settings of 12.3 (accepted 2026-12-14).

The config check refuses `runq = true` on macOS / Windows and when the eBPF sensor isn't in use,
naming the reason (same style as the existing "module not built" errors).

## 4. `ProbeHost` (Linux)

`ProbeHost` is named in [specs.md](specs.md) 7.4 and the conventions ("only through the sensors'
`ProbeHost`, loaded in the privileged part") but doesn't exist yet. Proposal:

- **Fixed probes, no module bytecode.** The probe programs live in `crates/sensor-linux/src/bpf/kperf.bpf.c`
  next to `scribe.bpf.c`, built the same way (clang, CO-RE, libbpf-rs skeleton). A module asks for
  probes **by name** (`runqlat`, `tcp_retransmit`; `tcp_state` dropped in step 4, section 13); it can't load its own BPF. This
  keeps the security review (phase 14) of the C code complete.
- The privileges keeper thread (`privileges::Keeper`, already holding `CAP_BPF` / `CAP_PERFMON`)
  loads and attaches them, then hands the **map file descriptors** to the unprivileged daemon side.
  The module reads per-CPU histogram maps and a ring buffer of retransmit events; it never holds
  capabilities.
- Kernel floor: `tp_btf` needs BTF (5.5+); the sensor's floor is already 5.8 (x86_64) / 6.0 (arm64).
  `tcp:tcp_retransmit_skb` with addresses is 4.16+, so no extra floor.
- Probes restart with capture after hibernation (the keeper already restarts capture).
- If the eBPF sensor isn't running (pcap fallback), `ProbeHost` is absent: tier 2 retransmits fall
  back to `sock_diag`, tier 3 is off with a health warning.

## 5. Changes outside the module

New functionality stays in the module, but two pieces of data only the sensors have:

1. **Handshake time on flows (additive, core + sensors):** the TCP flow tracker records when it saw
   the SYN and the matching SYN-ACK and adds `handshake: Option<Duration>` to the observation that
   completes the flow's first bytes (or to its close if no data came). eBPF sensor: from the
   socket-filter packets it already keeps. ETW without Npcap: `None`.
2. **DNS query timing:** the flow tracker already passes outgoing UDP whole; it keeps a small map
   (resolver, port, DNS id → sent time; 4,096 entries, 5 s TTL) and adds `dns_rtt` to the
   `DnsResponse` observation.
3. **Reading metrics back:** the storage API can write metric samples but has no query. Add
   `EventSink::metrics(name_prefix, labels, since, until, limit)` (conformance cases for SQLite
   and Postgres), used by `scribe metrics show`. Interface change → storage conformance update.
4. **`ProbeHost`** in `sensor-linux` and the keeper (section 4).

All additive; `API_VERSION` stays 1 (new calls only), schema version unchanged (metrics already
have a table since schema v2).

## 6. CLI and API

- `scribe metrics list` — series names with labels seen in the last day.
- `scribe metrics show <name> [--host H] [--since 1h] [--json]` — values over time (text sparkline,
  table with `--json`).
- `scribe kperf status` (from `GetModule` details, step 5) — which tiers run, which sources failed, series count
  after the cap, probes loaded.
- `scribe hosts` gains an optional `rtt` / `retrans` column when kperf is enabled (`--quality`).
- `scribe daemon status` per-module section: interval, last tick, samples per tick.

## 7. Storage and retention

Metric samples go to every sink whose `events` include `metric` (the default `[]` takes all kinds),
so turning kperf on fills the default SQLite events sink. Proposal: when `kperf` is enabled and a
sink takes metrics with `retention = ""` or over 30 days, `--check-config` warns and suggests a
separate metrics sink with `retention = "7d"`. Size on SQLite: ~60 bytes per sample (row plus index).

### 7.1 Rows per interval

Each sample is one row. Samples per tick, by what is enabled:

| Part | Series per tick | Typical laptop | At the caps |
|---|---|---|---|
| Tier 1, system | 9 (segments, retransmits, ratio, connect fails, resets, timeouts, UDP errors, load, CPU pressure) | 9 | 9 |
| Tier 1, per interface | 6 (bytes in / out, errors and drops per direction) | 2 interfaces: 12 | `max_interfaces` 16: 96 |
| Tier 2, per host | 12 (`connect_rtt_ms`, `retrans`, `srtt_ms` × count, p50, p90, max), only hosts active in the interval | ~8 hosts: ~96 | `top_hosts` 20 + `(other)`: 252 |
| Tier 2, per resolver | 4 (`dns_ms` × 4 statistics) | 1–2 resolvers: ~8 | ~4 resolvers: 16 |
| **Default (`counters`, `hosts`)** | | **~125** | **~375** |
| Tier 3 `runq` (Linux) | 19 (17 buckets, p50, p99) | +19 | +19 |
| `perf` (Linux) | 6 software / tracepoint / self, +3 with a PMU, +10 drop reasons, + per cgroup | +10 | +25 |
| **Everything on (Linux)** | | **~155** | **~420** |

Rows per day = samples per tick × 86,400 / `interval`:

| `interval` | Default, typical | Default, at the caps | Everything on, at the caps | SQLite a day (default typical / caps) | Suited for |
|---|---|---|---|---|---|
| `10s` | 1.08 M | 3.24 M | 3.63 M | 65 MB / 195 MB | Chasing a problem for an hour or two, then back; not as a setting to leave on |
| `30s` | 360,000 | 1.08 M | 1.21 M | 22 MB / 65 MB | Servers watched closely, short retention (≤ 3 days) |
| `60s` (default) | 180,000 | 540,000 | 605,000 | 11 MB / 32 MB | Desktop and laptop use with `retention = "7d"` (~75–225 MB) |
| `5m` | 36,000 | 108,000 | 121,000 | 2 MB / 6.5 MB | Long retention (30 days), fleets writing to Postgres |
| `15m` | 12,000 | 36,000 | 40,000 | 0.7 MB / 2 MB | Trends only; short spikes vanish into p90 / max |
| `1h` | 3,000 | 9,000 | 10,000 | 0.2 MB / 0.5 MB | Daily patterns only |

Longer intervals see more hosts each, so they reach the `top_hosts` cap more often: the "typical"
column is an under-estimate from `5m` on. Fleet sizing: rows per computer × computers, e.g. 100
laptops at `5m` ≈ 3.6–11 M rows a day in Postgres. `top_hosts` is the lever with the largest effect
(each host is 12 series); `hosts = false` leaves ~21 series (~30,000 rows a day at `60s`).

**User docs (step 5):** `docs/configuration.md` gets a `[modules.kperf]` section with the two tables
above in short form (series per part, rows and MB per day per interval, the "suited for" column) and
the retention advice; the readme's module list says kperf writes "about 10–30 MB a day at the default
interval, see configuration" and points there; `--check-config` names the expected rows per day when
it warns about retention.

## 8. Policy and alerts

`kperf` emits no alerts and no policy signals: these are not about a connection. It does run
**health checks in this phase** (decided 2026-12-14, question 3): conditions measured on the
computer, shown in `scribe daemon health` as `degraded: kperf.<check> (<value>)` (exit 0, so service
managers don't restart anything) and among the critical metrics of `scribe daemon status`. They are
kept apart from the module's own health (a failing source), so "the network is lossy" never reads
as "kperf is broken".

| Check | Condition (defaults) | Guard against noise | Systems |
|---|---|---|---|
| `kperf.retrans_high` | System retransmit ratio over 5 % | Only intervals with ≥ 1,000 segments sent | all |
| `kperf.if_errors` `{iface}` | Interface errors + drops over 10 /s | — | all |
| `kperf.dns_slow` | Plain-DNS p90 over 500 ms | ≥ 10 queries in the interval | all with packets |
| `kperf.cpu_pressure` | PSI `cpu some avg10` over 40 % | — | Linux |
| `kperf.runq_slow` | Run-queue p99 over 20 ms | `runq` on | Linux |

- **Hysteresis:** raised after the condition holds for `for_intervals` (5) intervals in a row, cleared
  after as many clean ones; one log line when it is raised and one when it clears. Intervals with no
  data (hibernation, a failed source) neither raise nor clear.
- **Config:** `[modules.kperf.health]` with `enabled = true` and one threshold per check
  (`retrans_ratio = 0.05`, `if_errors_per_s = 10`, `dns_p90_ms = 500`, `cpu_pressure = 40`,
  `runq_p99_ms = 20`, `for_intervals = 5`); 0 turns a check off; live reload.
- **Interface (additive):** `Module::conditions() -> Vec<Condition { id, detail, since }>` in
  `scribe-module-api`, default empty; the daemon adds them to `Health` and `Status`
  (`ModuleStatus.conditions`, additive API field, `API_VERSION` stays 1). Module conformance checks
  that ids start with the module id.
- **Not in this phase:** per-host checks (one lossy host is normal), webhooks for conditions, and
  using conditions as policy signals.

## 9. Tests

| Tag | What |
|---|---|
| functional | Parsers for `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/dev`, `/proc/pressure/cpu` from text fixtures; macOS `tcpstat` / Windows `MIB_TCPSTATS2` from byte fixtures; rate computation incl. counter wrap and reset; percentile and top-N with `(other)`; config checks |
| functional | Flow tracker: handshake time from a SYN / SYN-ACK fixture; DNS rtt from query / response pairs; missing SYN-ACK → `None` |
| integration | Module conformance (`scribe-module-conformance`); `ManualClock` ticks into a `MemoryStore` sink; `metrics()` query in both storage conformance suites |
| scenario | A replayed capture with three hosts (documentation addresses, `example.com` names), one with injected retransmits and a slow handshake: expected series and values |
| functional | Health checks: each condition raised after `for_intervals`, cleared after as many clean intervals, guards (too few segments or queries), gaps neither raise nor clear, thresholds of 0 off, reload |
| smoke | `scribed` with `kperf` enabled for two ticks on each CI system: tier 1 series present, no errors |
| privileged (Linux, Sensor tests) | `runqlat` and `tcp_retransmit` probes load under the keeper as `[daemon] user`, on the kernel matrix (5.8 – 6.18) |
| privileged (Linux, Sensor tests) | perf counters opened by the keeper as `[daemon] user`: software and tracepoint counts move under load; hardware series absent without a PMU (container, virtme-ng guests, GitHub runners); at `perf_event_paranoid` above 2 on the Ubuntu runner: opened, or refused with the reason (question 7) |
| manual (hardware Linux) | Hardware counters on a machine with a PMU (question 6): checklist in section 11 |

New fixtures go through `crates/test-support/src/fixtures.rs` (`gen-fixtures`); never real traffic.

## 10. Steps and effort

| Step | Work | Days |
|---|---|---|
| 1 | Crate, config, tier 1 on Linux / macOS / Windows, rates, cardinality cap, module conformance | 2–3 |
| 2 | Handshake and DNS timing in the flow tracker (core field, pcap and eBPF paths), tier 2 aggregation | 2–2.5 |
| 3a | Confirm the Windows Kernel-Network retransmit events on the runner (section 11, question 5); needs one approved workflow run | 0.5 |
| 3 | Retransmits and srtt per host: `sock_diag` (Linux), Kernel-Network 14 / 30 (Windows); macOS and Windows srtt later | 1–2 |
| 4 | `ProbeHost`, `kperf.bpf.c` (`runqlat`, `tcp_retransmit`, `tcp_state`), keeper hand-off, kernel matrix | 2.5–3.5 |
| 4b | perf events (section 2.4): software, tracepoint and hardware counters opened by the keeper, self counters, `skb_drop` probe with reasons, cgroup counters; tests with and without a PMU | 1–1.5 |
| 5 | Metric query in the storage API, `scribe metrics`, `scribe kperf status`, `hosts --quality`, docs incl. the row tables of section 7.1 | 1.5–2 |
| 6 | Health checks (section 8): `Module::conditions`, daemon `Health` / `Status`, the five checks, hysteresis, config | 1–1.5 |
| | **Total** (≈ 2,250 prod LOC incl. ~330 C, ≈ 880 test) | **11.5–16.5** |

Slightly above the earlier 8–12 day guess because of the storage query and `ProbeHost`, which
didn't exist when that guess was made.

## 11. Decisions on the open questions (2026-12-14)

1. **Default on?** **Built by default one release after kperf ships, enabled only by the user.** Done 2026-12-29. Row
   counts per interval are in section 7.1; step 5 puts them in the user docs.
2. **Windows srtt:** **Later.** Windows tier 2 has handshake time and retransmits, no `srtt_ms`. To
   look at again: the ETW `Microsoft-Windows-TCPIP` provider (whether it carries RTT without
   Administrators), or `SetPerTcpConnectionEStats` from an elevated helper.
3. **Health checks from metrics:** **Now**, in this phase (section 8, step 6).
4. **macOS `xtcpcb_n`:** **Without for now**: macOS gets tier 1 and handshake / DNS timing. Planned
   for later: a check on current macOS (14–26) whether `net.inet.tcp.pcblist_n` fills `t_srtt` and
   the retransmit fields for other users' sockets without root; if yes, `retrans` and `srtt_ms` per
   host for macOS (about 1 day).
5. **Windows Kernel-Network retransmit ids:** **Confirm first** (step 3a, before step 3): a small
   PowerShell script in the Sensor tests workflow (`scripts/ci/etw-retransmit-check.ps1`) starts an
   ETW session on Microsoft-Windows-Kernel-Network (all keywords, no id filter) and, during it,
   (a) connects to an unreachable documentation address (`192.0.2.1:9`, SYN retries) and (b) sends
   a few MB to a local listener on a second address of the runner while a firewall rule drops the
   traffic for a second mid-transfer, forcing data retransmits. It decodes the session
   (`tracerpt` to XML) and prints every event id seen with its fields. Expected: 14 (IPv4) and 30
   (IPv6) with pid, size, addresses and ports, as the classic TcpIp `Retransmit` event. The result
   goes into the conventions; if the ids differ, step 3 uses what was seen; if no retransmit event
   exists, Windows keeps only the system-wide `dwRetransSegs`. One workflow run, on approval.
6. **PMU on CI:** **No PMU on CI** is assumed: the tests there check that hardware series are absent
   and `scribe kperf status` says `no PMU`. **Manual check on hardware Linux** before the phase is
   called done: on a bare-metal machine (or a KVM guest with `-cpu host`), with `[daemon] user` set
   and `perf = true`: `scribe kperf status` lists the PMU; after two ticks `kperf.ipc`,
   `kperf.cache_miss_ratio`, `kperf.branch_miss_ratio` exist and are plausible (IPC 0.2–5); a
   `stress-ng --cpu` run moves them; with more hardware events than counters the scaled values stay
   within 10 % of a run with fewer events (multiplexing). Kernel, CPU and results go into
   `workfiles/status.md`. The probe from 2026-12-01 is checked in as `scripts/dev/perf-probe.c`
   for this.
   **Done 2026-12-18** on bare metal: Intel Core i9-14900KF (hybrid: PMUs `cpu_core` and
   `cpu_atom`, no `cpu`), Ubuntu kernel 6.8.0-137, `perf_event_paranoid` 4, scribed started as root
   with `[daemon] user` set, `perf = true`, `cpu = "log"`. `scribe kperf status`: `pmu yes`
   (legacy hardware events opened per CPU land on that CPU's PMU, so the hybrid split needs
   nothing). Idle: IPC 0.98–1.14, cache-miss ratio 0.08–0.26, branch-miss ratio 0.024–0.033. Busy
   loops on all 32 CPUs moved them (shell loops forking `date`: IPC 0.83, cache misses 0.043; awk
   loops: IPC 2.04, cache misses 0.35, branch misses 0.000), CPU 0.6 → 99 %. No stall series (the
   CPU has no generic stall events, as expected). **Multiplexing** (the awk load alone, then with
   `perf stat -a` holding 14 hardware events): the first run was **12 % low on IPC and 86 % low on
   the cache-miss ratio** with `perf stat`'s own figures matching the run alone (IPC 2.05, misses
   0.36): see section 13. After the fix: IPC 2.033–2.048 alone, 2.038–2.049 multiplexed; cache
   misses 0.345–0.383 alone, 0.311–0.366 multiplexed (`perf stat`: 0.357). stress-ng wasn't
   installed on that PC; busy loops stood in for it. (`scripts/dev/perf-probe.c` isn't in the
   repository; `perf stat` served as the reference.)
7. **Debian / Ubuntu `perf_event_paranoid` 3–4:** explained below; **plan:** the keeper tries one
   software counter at start; `EACCES` refuses `perf = true` with the reason and the fix.

### 11.1 `perf_event_paranoid` above 2

Upstream Linux knows levels −1 to 2; at 2 (the upstream default) unprivileged users may count
only their own processes in user mode, and since 5.8 `CAP_PERFMON` lifts all of these limits
(the kernel's *perf security* guide).

Debian and Ubuntu add stricter levels with their own kernel patches, outside upstream:

- **Debian, level 3** (Debian's default): `perf_event_open` is refused to any process without
  `CAP_SYS_ADMIN`. The patch predates `CAP_PERFMON` and checks `CAP_SYS_ADMIN` only. Debian bug
  #994044 (2021) asked for `CAP_PERFMON` to count too; it was closed in 2025, and whether current
  Debian kernels apply that is not confirmed.
- **Ubuntu, level 4** (Ubuntu's own extra level): also demanded `CAP_SYS_ADMIN` until a 2025
  Ubuntu kernel patch (applied to the 22.04, 24.04 and newer kernels in November 2025) made it
  accept `CAP_PERFMON`. Kernels from before that update still refuse.

Consequences for scribed:

- The keeper holds `CAP_PERFMON`, never `CAP_SYS_ADMIN` (it would give root-like power to the part
  of scribed that stays privileged; section 9a of the conventions). So on a kernel whose level-3 /
  level-4 patch checks `CAP_SYS_ADMIN`, perf counters can't be opened.
- The eBPF sensor is not affected: it attaches through the BPF syscall (`fentry`, links), not
  `perf_event_open`, and runs on the Ubuntu runner today. Tier 3 probes are attached the same way.
- When `perf = true` and the test counter fails with `EACCES`, scribed refuses that option at start
  and on reload with: *perf counters are blocked by `kernel.perf_event_paranoid = N` on this kernel;
  set it to 2 (`sysctl kernel.perf_event_paranoid=2`, persistent in `/etc/sysctl.d/`) or leave
  `perf = false`*. The rest of kperf runs. Lowering the level is the administrator's choice and
  widens perf access for every user, so scribe never changes it itself.
- **Checks:** the Sensor tests on the Ubuntu runner record its level and whether the keeper opens
  counters (expected: opens on a patched kernel); a Debian 13 run in the build container (level 3)
  shows the refusal path. Both results go into the conventions.

## 12. Sections, on-demand views, timed captures, summary (accepted 2026-12-14)

Source: the Thomas-Krenn wiki article *Linux performance counters with perf and perf-tools* (perf
commands, `perf stat` default counters, event kinds, Brendan Gregg's perf-tools) and its perf-tools
map, which places each tool on a layer of the system. Accepted on 2026-12-14; where it differs from
sections 1–3, this section wins. Values stay **Proposed** until the phase starts, like the rest.

**Scope change (accepted).** Taking the map's layers as sections makes kperf a general system
monitor next to the connection tracker. The non-network sections are off or on demand by default
and never touch flows, policy or alerts.

### 12.1 Sections (from the map)

Every metric belongs to one section. Tools named are the perf-tools on that layer of the map;
scribe takes their *counts*, not their per-event logs. "BPF" means a fixed probe in `kperf.bpf.c`
loaded by `ProbeHost` (section 4); "perf" means counting through `perf_event_open` (section 2.4).

| Section | Map layer and tools | Metrics | Linux source | macOS | Windows |
|---|---|---|---|---|---|
| `cpu` | CPU (PMU, the article's *RAW CPU counters*) | `ipc`, `cache_miss_ratio`, `branch_miss_ratio`, `stalled_frontend_ratio`, `stalled_backend_ratio`, `cpu_util` (`perf stat`'s default set) | perf hardware events (PMU), `/proc/stat` | `cpu_util` (`host_processor_info`) | `cpu_util` (PDH `% Processor Time`) |
| `sched` | Scheduler: `execsnoop`, `killsnoop` | `ctx_switches`, `cpu_migrations`, `runq_latency_us` (tier 3), `cpu_pressure`, `load`, `execs` and `forks` per second, `signals` per second `{signal}`, top programs by execs | perf software events, BPF `runqlat`, tracepoint counts `sched:sched_process_exec` / `sched_process_fork` / `signal:signal_generate`, PSI | `load` | `load` (processor queue) |
| `syscalls` | System call interface: `syscount` | `syscalls` per second, top 10 syscalls `{syscall}`, error ratio, top 5 programs `{process}` | BPF on `raw_syscalls:sys_enter` / `sys_exit` (per-CPU hash, counts only) | — | — |
| `fs` | VFS and file systems: `opensnoop`, `cachestat` | `opens` and `open_errors` per second, top programs by opens, `page_cache_hit_ratio`, dirty / writeback MB | BPF on `syscalls:sys_enter_openat` / `sys_exit_openat`; `/proc/vmstat` and `/proc/meminfo` for the cache (not `cachestat`'s kprobes, which depend on kernel function names) | — | — |
| `disk` | Block device and disks: `iosnoop`, `iolatency`, `bitesize` | `iops` and `mb` read / write `{disk}`, `io_latency_ms` p50 / p99 + log2 histogram, `io_size_kb` histogram, `util` % | `/proc/diskstats` (every user); BPF `block:block_rq_issue` / `block_rq_complete` for latency and size histograms | `iops`, `mb` (IOKit `IOBlockStorageDriver` statistics) | `iops`, `mb`, `io_latency_ms` avg (PDH `PhysicalDisk`) |
| `net` | Sockets, TCP / UDP, IP, Ethernet: `tcpretrans` | tiers 1 and 2 as specified (sections 2.1, 2.2), `skb_drops` `{reason}` | as specified | as specified | as specified |
| `mem` | Virtual memory | `page_faults` minor / major, `swap_in` / `swap_out`, `mem_pressure`, `mem_available_mb` | `/proc/vmstat`, `/proc/meminfo`, PSI `memory` | `host_statistics64` (`vm_stat`) | PDH `Memory` |
| `tracepoints` | *Various*: `tpoint`; kernel functions: `funccount` | counts per second of tracepoints from an allowlist `{tracepoint}` | perf tracepoint counting (needs root once at start for the ids, section 2.4) | — | — |

Not taken from the article: `perf record` / `perf top` **sampling** with symbol resolution
(profiling), `perf probe` / `kprobe` / `functrace` / `funcgraph` / `funcslower` (**arbitrary** kernel
functions: a module would choose what the privileged part attaches, against section 4's fixed-probe
rule), and per-event logs from the snoop tools (who opened which file, command lines, signal
targets). Counting from a fixed tracepoint allowlist (`tracepoints` section) is the safe subset of
`tpoint` / `funccount`.

**Privacy:** stored labels are only what scribe already stores (program path) plus syscall,
signal, disk and tracepoint names. File paths and command lines are never stored; at most the live
view (12.2) shows the last 20 opens or execs, kept in memory only.

### 12.2 Three ways to read a section

| Mode | What it does | Stored | Cost |
|---|---|---|---|
| **Live** (on demand) | `scribe kperf live [section …] [--every 1s]`, a `top`-style view refreshed every step (default 1 s, 250 ms–10 s); the TUI / desktop kperf pages use the same API stream (`Kperf.Live`) | nothing | the section's counters and probes are opened when the first viewer starts and closed 10 s after the last one leaves |
| **Logged** (interval strategy) | samples every `interval` with the aggregation of section 2.2 (rates, `count` / `p50` / `p90` / `max`, `top_hosts` and other top-N caps) | metric samples, as now | always open |
| **Capture** (real time for N seconds) | `scribe kperf capture <section|metric> … --every 1s --for 60s [--pid P]`: stores every step for that window, then stops by itself; `--stop` ends it early; hibernation ends it | metric samples labelled `capture = <id>`, same names as logged ones | opened for the window |

Capture rules: step 250 ms–60 s, `--for` up to `capture_max` (default 10 min, at most 1 h), one
capture at a time; before it starts, the CLI prints the expected rows (series × steps) and asks when
it is over 100,000 (`--yes` skips). Top-N caps and the privacy rule apply as in logged mode.
`scribe kperf captures` lists them (id, sections, start, step, rows); `scribe metrics show
--capture <id>` reads one back (section 5.3's query with a label filter). A capture's rows follow the
sink's retention like any metric.

### 12.3 Config

Each section is `off`, `demand` (live and capture only) or `log` (also logged every `interval`).
This replaces `counters`, `runq` and `perf` of section 3.1 (kperf has no released config yet, so
there is nothing to migrate):

```toml
[modules.kperf]
interval = "60s"
capture_max = "10m"
summary = "log"            # the summary counters (12.4), logged even when their sections are "demand"

[modules.kperf.sections]
net = "log"                # tiers 1 and 2 (hosts, top_hosts, by_process stay as in 3.1)
sched = "demand"
cpu = "demand"             # perf_hardware = "auto" as in 2.4
mem = "demand"
disk = "demand"
fs = "off"
syscalls = "off"
tracepoints = "off"

[modules.kperf.tracepoints]
allow = ["skb:kfree_skb", "tcp:tcp_retransmit_skb", "sched:sched_switch"]
```

Sections a system can't serve (`syscalls` on macOS, say) are refused by the config check with the
reason, as `runq` is now. The allowlist is checked against the kernel's tracepoint list at start;
unknown names are a health warning, not a stop.

### 12.4 Summary

A first page (TUI page `Kperf`, desktop view `kperf`, `scribe kperf summary`) with up to three
counters from each section, and the section list next to it to open one:

| Section | Summary counters |
|---|---|
| `cpu` | CPU %, IPC, cache-miss % (IPC and cache-miss with a PMU only) |
| `sched` | run-queue p99, context switches/s, execs/s |
| `syscalls` | syscalls/s, top syscall, error % |
| `fs` | opens/s, open errors/s, page-cache hit % |
| `disk` | IOPS, MB/s, I/O latency p99 |
| `net` | retransmit %, connect RTT p50, DNS p90 |
| `mem` | available MB, major faults/s, memory pressure |
| `tracepoints` | the three busiest allowlisted tracepoints |

The interfaces' page groups these by question instead of by section (2026-12-24, ui-spec 5 step 6),
with more counters that only the live view and its captures carry (`summary::LIVE_COUNTERS`):
`sched` `pressure_pct` (CPU pressure), `disk` `busy_pct` (the busiest disk), `net` `bytes_in`,
`bytes_out`, `if_errors` (the worst interface's errors and drops), `connect_fails` and `timeouts`.
They are not logged and `scribe kperf summary` doesn't print them. `details` has the health limits
in effect by counter (`limits`: `net.retrans_pct`, `net.if_errors`, `net.dns_p90_ms`,
`sched.pressure_pct`, `sched.runq_p99_ms`; a check that is off has none).

`details` also lists the metrics each section can give on this system with this configuration
(`metrics`, `available.rs`; hardware-dependent ones such as stalled cycles are left out) and whether
an interval has passed (`interval_done`), so a page can list its rows before the first frame. The
view `interval` beside a section adds the last interval's per-host times and run-queue latency
(`summary::PER_INTERVAL`) to its frames; captures refuse it, since the interval stores them already.

A section that is `off` shows as `off`; one with no source on this system as `—`. With
`summary = "log"` the summary counters (~24 series) are logged at `interval`: about 35,000 rows
a day at `60s` (~2 MB on SQLite), and the health checks of section 8 can use them. Opening a summary
counter's section that is only `demand` starts its live view.

### 12.5 Rows, cost and effort

- Rows: logged sections add to section 7.1, roughly `cpu` 6, `sched` ~35 (with the runq histogram),
  `syscalls` 17, `fs` 10, `disk` ~30 per disk, `mem` 6, `tracepoints` one per allowlisted name. A
  1 s capture of `net` + `sched` for 60 s is ~25,000 rows at the caps.
- CPU: `/proc` and perf counting are cheap. `syscalls` and `fs` probes run on **every** syscall /
  open (tens of ns each); `disk` on every I/O. That is why they default to `off` / `demand`; the
  load tool (`scribe-load`) gets a `--kperf` option to measure each section against NFR-2.
- Tests: parsers for `/proc/diskstats`, `/proc/vmstat`, `/proc/meminfo`, `/proc/stat` from text
  fixtures; macOS / Windows from byte fixtures; mode switching (live opens and closes, capture stops
  on time and on hibernation); privacy (no path or command line reaches a sink); probes on the kernel
  matrix.

| Step | Work | Days |
|---|---|---|
| 7 | Section model, `off` / `demand` / `log`, live stream (`Kperf.Live`), open / close on demand, config check | 2–2.5 |
| 8 | Captures: step timer, labels, row estimate, `captures` list, query by capture | 1.5–2 |
| 9 | `cpu` (stalled cycles, CPU %), `mem`, `disk` from OS tables on all three systems | 2–3 |
| 10 | BPF probes: `syscount`, `opens`, `block_rq` histograms; tracepoint counts for execs, forks, signals; allowlist | 2.5–3.5 |
| 11 | Summary in CLI, TUI and desktop pages; mockups updated | 1–1.5 |
| | **Added** | **9–12.5** |

Phase 15 grows from 11.5–16.5 to 20.5–29 days.

## 13. Found while implementing

**Step 1 (2026-12-15):**

- **macOS 27 shows the TCP statistics to root only.** Without root, `sysctl net.inet.tcp.stats`
  answers with a `tcpstat` of zeros (`netstat -s -p tcp` says 0 packets sent with 24 open
  connections; with sudo, 3.86 M sent and 12,361 retransmitted; macOS 27.2.1). UDP, IP and interface
  counters are not affected. kperf reads an all-zero `tcpstat` as *no counters*, never as an idle
  system. Decided: the root helper of the privilege split serves the struct (one more fixed
  request without input) in step 4, with `ProbeHost`; until then macOS logs interfaces, UDP and load.
- **Gaps in 2.1:** macOS has no count of resets sent (`tcps_sndrst` doesn't exist) and no output
  drop count (`if_data64` has no `ifi_oqdrops`); Windows has no timeouts. Windows resets come from
  `dwOutRsts` (resets sent, as Linux `OutRsts`) rather than `dwEstabResets`.
- **Sections:** `kperf.load` and `kperf.cpu_pressure` belong to `sched` (12.1 wins over 2.1); the
  counters to `net`.
- **Metric names:** the manifest allows one dot (`kperf.<identifier>`), so 2.2's
  `kperf.connect_rtt_ms.p50` can't be declared. To decide in step 2: a `stat` label
  (`kperf.connect_rtt_ms {host, stat = p50}`) or the name `kperf.connect_rtt_ms_p50`.

**Step 3a (2026-12-15), Sensor tests runs `49639305895` and `49641443634` (`windows-latest`, build 26100):**
`scripts/ci/etw-retransmit-check.ps1`, step *Kernel-Network retransmit events* (Windows). It
follows question 5 with two changes: the listener is on the runner's own IPv4 address (no second
address added), and the system retransmit counters (`Win32_PerfRawData_Tcpip_TCPv4` / `v6`) before
and after tell "no retransmit was forced" from "no event for it".

- **SYN retries: id 16** *Reconnect attempted* (task `KERNEL_NETWORK_TASK_TCPIP`), one per retried
  SYN (3 for `192.0.2.1:9` in 8 s), with `PID`, `size` (0), `daddr`, `saddr`, `dport`, `sport`,
  `seqnum`, `connid` (both 0). The system counter `SegmentsRetransmitted` rose by exactly those 3,
  so Windows counts SYN retries as retransmitted segments. IPv6 (probably 32) not seen: the runner
  has no IPv6 route (`2001:db8::1` failed at once).
- **Data retransmits: not forced.** The firewall rule didn't drop traffic to the computer's own
  address (the transfer finished and no other retransmits were counted), so ids 14 / 30 are neither
  confirmed nor ruled out. Data retransmits need a peer that isn't the computer itself.
- **Data retransmits: id 14** *Data retransmitted* (second run, Sensor tests `49641443634`): an
  HTTP request on an open connection to `example.com:80` while a /32 route to an unused next hop
  on the runner's subnet (10.1.15.254) dropped its packets for 3 s gave 8 events for that
  connection, with `PID`, `daddr`, `saddr`, `dport`, `sport` (`size` 0, `seqnum` / `connid` 0), and
  the system counter rose by 9. A firewall rule added after connecting ended the connection rather
  than dropping its packets (no response, no retransmit); a /32 route onto the loopback interface
  changed nothing. **IPv6 (30) not seen** (the runner has no IPv6); the provider pairs its IPv4 /
  IPv6 events 16 apart (10 / 26, 12 / 28, 16 / 32), so step 3 takes 30 and checks it where IPv6
  exists. Decided for step 3 on Windows: `kperf.retrans {host}` from ids 14 / 30 (data) and 16 / 32
  (SYN retries), keyed by remote address and port; no segment size.
- Other ids seen: 10 / 11 (data sent / received), 12 (connection attempted, with `mss`, window and
  option fields), 13 (disconnect), 15 (connection accepted).

**Step 3, Linux (2026-12-15):** `kperf.srtt_ms` and `kperf.retrans` per host from `sock_diag`.

- **Source:** each tick (and at start / wake-up, as a baseline) one `NETLINK_SOCK_DIAG` dump per
  family of established and listening TCP sockets with `INET_DIAG_INFO` (`crates/module-kperf/src/
  sockdiag.rs`; no privileges, every socket of the network namespace, at most 65,536). Only the
  daemon's own network namespace is seen.
- **Values:** `srtt_ms` is each open connection's `tcpi_rtt` at the tick; `retrans` is each open
  connection's growth of `tcpi_total_retrans` since the last tick (all of it for a socket opened
  since, by socket cookie; connections without growth give no value, see step 3 Windows). Both
  get `count`, `p50`, `p90`, `max` over the connections, under the same `top_hosts` cap as `connect_rtt_ms`. The first dump after a start or
  wake-up is a baseline (no `retrans`). Retransmits of a connection that closed between two ticks
  are missed; the `tcp_retransmit` probe of step 4 counts them.
- **Naming:** the flow hook remembers each TCP flow's (local, remote) addresses with its host key
  (and program with `by_process`; at most 65,536, oldest out), kept while the socket is open; a
  socket whose flow wasn't seen (opened before scribed) goes under its destination IP. Accepted
  connections (local address and port of a listening socket, or its port on the wildcard address)
  and loopback are left out: scribe tracks outgoing connections.
- **Kernels without `CONFIG_INET_DIAG`** (found: Apple's `container` VM kernel 6.18 used by the
  Linux build container) answer `ENOENT`: a health warning naming the option; the rest of kperf
  runs. The real dump is checked by `this_kernel_lists_an_open_connection_with_tcp_info`, which
  skips on such kernels, except where `SCRIBE_REQUIRE_SOCK_DIAG` is set (the Tests workflow on
  Linux), so CI proves the real dump: passed on `ubuntu-latest` in Tests run `49648722506`
  (2026-12-15).

**Step 4b (2026-12-16):** perf counters, drops by reason, scribed's own cost.

- **Probe host (additive):** two more probes by name. `perf`: `perf_event_open` in counting mode,
  system-wide, one group per online CPU, opened on the privileged side (the keeper's
  `CAP_PERFMON`, like the eBPF probes) with no thread to hold them; groups: software
  (`ctx_switches`, `cpu_migrations`) and with `ProbeOptions.hardware` three hardware pairs
  (cycles / instructions, cache references / misses, branches / misses), pairs so each fits the PMU
  and its ratio is measured over the same time. Values scaled by enabled / running; a group that
  ran under 10 % on any CPU, or misses a CPU, gives no values that read. `ProbeReading::Counters`
  (cumulative, by name) plus key `pmu` (1 / 0) with hardware wanted. `EACCES` / `EPERM` on the
  first software counter gives the section 11.1 message (with the paranoid level when above 2).
  The `perf_event_attr` is written by hand (72 bytes, `PERF_ATTR_SIZE_VER1`), no
  `perf-event-open-sys`: no new dependency and no MSRV question. CPUs coming online later are
  counted from the next open (reload or wake-up), not the next tick.
- **`skb_drop` (eBPF, not a tracepoint count):** `tp_btf/kfree_skb` counts per CPU into
  `skb_drops[reason]` (256 slots, reasons ≥ 254 as `other`); the loader tries the program that reads
  the reason argument and falls back to `skb_drop_any` (reason `unknown`) where the verifier
  refuses it (before 5.17). Names from the kernel BTF `enum skb_drop_reason`
  (`SKB_DROP_REASON_NO_SOCKET` → `no_socket`), read on the module side. The tracepoint count of
  section 2.4 would need tracefs ids read as root; the eBPF probe gives the total and the reasons
  in one. `consume_skb` (normal frees, `SKB_CONSUMED`) isn't seen.
- **Self counters from `getrusage(RUSAGE_SELF)`**, not perf: one call covers every thread of
  scribed (a perf counter on the process counts one thread unless opened per thread), needs nothing
  and works on macOS too. `kperf.self_task_clock_ms` is CPU ms per second (user + system),
  `self_ctx_switches` and `self_page_faults` per second.
- **Config and sections:** `perf = false`, `perf_hardware = "auto" | "off"`; `cpu` can now be
  logged and needs `perf = true` (config error otherwise). `perf` probe with `sched` or `cpu` logged
  (hardware with `cpu` and `auto`); `skb_drop` with `net` logged; self cost with `cpu`. Series:
  `kperf.ctx_switches`, `kperf.cpu_migrations` (sched), `kperf.ipc`, `kperf.cache_miss_ratio`,
  `kperf.branch_miss_ratio`, `kperf.self_*` (cpu), `kperf.skb_drops` total and `{reason}` top 10 per
  interval plus `(other)` (net); `--check-config` counts 20 more samples per interval.
- **Refused counters are a health warning**, not a refused option (section 11.1 said refuse
  `perf = true` at start and on reload): `configure` runs before the probe host is reachable, and
  the rest of `perf` (drops, own cost) still works. `scribe kperf status` shows `perf failed: …`
  and `pmu` (`yes`, `no PMU`, `off`).
- **Not in this step:** the manual PMU check of question 6 (needs bare metal). The cgroup counters
  followed the same day (below).
- **Cgroup counters (`perf_cgroups`, 2026-12-16):** up to 16 paths below the cgroup root (leading
  / trailing `/` dropped; `.`, `..`, empty parts and `@` refused with the line). With `perf = true`
  and `cpu = "log"`, `ProbeOptions.cgroups` asks the `perf` probe for, per cgroup and CPU,
  `PERF_FLAG_PID_CGROUP` groups of `task_clock` (ns) and `ctx_switches`, plus cycles /
  instructions with a PMU; the directory is `/sys/fs/cgroup/<path>` (v2), else
  `/sys/fs/cgroup/perf_event/<path>` (v1). Keys `<event>@<path>`; a cgroup that can't be opened
  gives `missing@<path>` = errno and the others go on. Series `kperf.cgroup_cpu_ms`,
  `kperf.cgroup_ctx_switches`, `kperf.cgroup_ipc` `{cgroup}`; missing ones are a health warning
  (`not found under /sys/fs/cgroup (not running yet?)`) and the probe is opened again after 10
  intervals with one missing (one interval of system counters lost then). `--check-config` counts
  3 more samples per cgroup. A cgroup whose directory exists but whose perf open says ENOENT is
  reported as `EOPNOTSUPP` ("this kernel can't count per cgroup"): no perf_event controller on
  that hierarchy. The virtme-ng matrix kernels 5.8–6.18 gave ENOENT there (the privileged test
  then skips the cgroup part); the Ubuntu runner and the Apple container count. Checked in the Linux container: a child cgroup with a 200 ms shell
  spin gave 132 ms of `task_clock` (the rest is `date` forks waiting), the missing one ENOENT.
- **Checked:** decoding and scaling tests on every system; the module with a fake host; in the
  Linux container (6.18, arm64 VM, paranoid 2, root): software counters move, `pmu` 0 and no
  hardware values, 20 UDP datagrams to a closed port counted as 20 `no_socket` drops.

**Step 6 (2026-12-16):** health checks.

- **Interface (additive):** `Module::conditions() -> Vec<Condition { id, detail, since }>`
  (default empty, `Eq`); the module host reads it into `ModuleStatus.conditions` only while the
  module runs (none while paused or failed) and logs one `warn` line when a condition is raised and
  one `info` line when it clears, compared after each tick by (id, since). The API adds each to the
  critical metrics (`kind` = its id, `detail` = `<id> (<detail>)`), so `Health` is degraded, never
  unhealthy, and to `Module.conditions` (`ModuleCondition { id, detail, since_ms }`, field 9).
  Module conformance checks ids are `<module>.<check>`.
- **kperf** (`health.rs`): the five checks of section 8 with the defaults there. Inputs per
  interval: segments sent and resent and per-interface errors + drops (in and out) from the two
  counter readings, PSI from the reading, DNS p90 over every answer of the interval (all
  resolvers; a new aggregate beside the per-resolver tables), runq p99 from the `runqlat` samples
  (the bucket's upper bound). A guard not met, a counter reset or an interface missing from either
  reading is no data. The checks read the counters even when `net` / `sched` is `demand` (the
  reader reads everything anyway); a section `off` drops its checks' inputs. `if_errors` keeps one
  state per interface (one condition each, same id). Raised after `for_intervals` bad intervals in
  a row, detail updated while raised, cleared after as many clean ones; a clean interval resets
  the bad count and vice versa. States neither raised nor counting are dropped. Reload applies
  thresholds from the next interval and drops a check turned off at once; `stop` clears all;
  `pause` keeps them (gap) and the host hides them.
- **Config:** `[modules.kperf.health]` as section 8; `retrans_ratio` 0–1, `cpu_pressure` 0–100,
  others ≥ 0, `for_intervals` 1–1000, errors with their line; `effective_config` lists it.
- **CLI:** `scribe kperf status` lists the conditions (`conditions: none` or one line each);
  `scribe daemon health` / `status` show them as reasons and `!` lines without changes.

**Step 5 (2026-12-16):** metric query, `scribe metrics`, `scribe kperf status`, `hosts --quality`, docs.

- **Storage API (additive, conformance cases):** `EventSink::metrics(&MetricQuery { name, labels,
  since, until, limit })` gives the newest `limit` samples of one metric (whole name; every label
  given must match; `since` inclusive, `until` exclusive), oldest first, with the total that
  match; `EventSink::metric_series(prefix, since, limit)` the distinct (name, labels) with sample
  count and first / last time, ordered by name then labels. Defaults `Unsupported`. SQLite filters
  labels with `json_extract`, Postgres with `labels @> $4::jsonb`; a Postgres sink reads only rows
  of its own `machine` (scribed always sets it), so one computer's `scribe metrics` never mixes in
  the fleet's. The storage manager asks the first queryable sink that takes `metric`. Schema
  unchanged.
- **API (additive, `API_VERSION` 1):** `QueryMetrics(name, labels, since_ms, until_ms, limit)`
  (default last hour; at most 20,000 samples, under the 4 MiB message limit) and
  `ListMetricSeries(prefix, since_ms)` (default last day; at most 5,000, `truncated`), read
  access. `Module.details_json` carries a new `Module::details()` (default `None`), read from the
  daemon's status snapshot and guarded against panics.
- **`scribe kperf status` is not a module service** (section 6 said one): `GetModule("kperf")`'s
  details give the settings in effect, the sources (`counters ok / none`; srtt `sock_diag` or its
  error; retransmits from the `tcp_retransmit` probe, `sock_diag`, Kernel-Network events or none),
  each probe's state (`off`, `loaded`, `not on this system`, `failed: …`) and the last interval
  (time, samples, hosts); `ListMetricSeries("kperf.")` adds the series stored in the last day. No
  kperf proto, so the CLI needs no `kperf` feature.
- **CLI:** `scribe metrics list [--prefix] [--since 1d] [--json]`; `scribe metrics show <name>
  [--host H] [--label k=v]… [--since 1h] [--json]` prints a line per label set (N, min, max, last,
  a 40-character sparkline, oldest to newest) and says when the newest 20,000 cut the window;
  `scribe hosts --quality [--json]` adds RTT (the newest `kperf.srtt_ms` p50 of the last hour, else
  the handshake p50, marked `*`) and RETRANS (`kperf.retrans` `count` summed over the hour:
  connections that retransmitted).
- **`--check-config`:** with kperf enabled, a warning per sink that takes metrics and keeps them
  forever or over 30 days, with the rows and SQLite MB a day expected (125 samples per interval
  with `hosts`, 21 without, 60 bytes a row). The default sink (30 days) gets none. Sinks have no
  catch-all module kind, so a main sink without metrics lists `url.request` etc. by name.
- **Docs:** `docs/configuration.md` has `[modules.kperf]` with the row tables of 7.1 in short form
  and a two-sink example; the readme names the size and the commands; `docs/api.md` the calls.
- **Checked:** conformance on the reference sink, SQLite and Postgres 16 (local container; plus a
  Postgres test that reads keep to the machine); daemon integration test of both calls; the real
  `scribe` against the mock API (scenario test); printers; kperf details.

**Step 4 (2026-12-15):** `ProbeHost`, `kperf.bpf.c`, run-queue latency, retransmit events.

- **Unprivileged reads use `mmap`, not `bpf()`.** Before kernel 6.5 every `bpf()` command needs a
  capability while `kernel.unprivileged_bpf_disabled` is set (the default on most distributions),
  so map fds alone wouldn't let the module look up elements. `runqlat` writes per-CPU log2
  histograms into a `BPF_F_MMAPABLE` array (`runq_hist`, one 216-byte value per CPU, ≤ 512 CPUs);
  `tcp_retransmit` writes 40-byte records into a 1 MiB ring buffer read through its mmap
  interface (consumer page writable, producer page and data area mapped twice, read-only) and
  counts what didn't fit in a mmapable `retrans_lost` (one counter per CPU). No atomic
  instructions: each CPU writes only its own entries, because kernel 5.8's verifier refuses the
  atomics clang emits ("BPF_STX uses reserved fields", Sensor tests run `49666955206`). Layouts in `src/bpf/kperf.h`, mirrored by
  `sensor-linux/src/probes.rs`.
- **Module API (additive):** `scribe_module_api::probe` with `ProbeHost::open(name, &ProbeOptions
  { tgid })` → `Box<dyn Probe>`, `Probe::read()` → `ProbeReading::Histogram` (cumulative, 27
  slots) or `Retransmits { events, lost }`, `ProbeError` (`Unknown`, `Unavailable`, `Read`).
  `ModuleContext::probes: Option<Arc<dyn ProbeHost>>`, given by the module host only to modules
  whose manifest declares `Privilege::Bpf` (kperf declares it while `sched = "log"` or `hosts`).
- **One thread per probe.** `LinuxProbeHost::open` runs a job on the privileged side, the keeper
  once scribed has dropped root (`[daemon] user`), else directly; the job starts a thread (which
  inherits the capabilities) that loads only the asked-for programs and maps (autoload /
  autocreate), attaches, hands duplicated map fds back and holds the links until the probe is
  dropped. Dropping detaches: hibernation (`pause`) closes the probes, waking opens them again.
  The daemon keeps the keeper in a shared slot set when it drops root, so later opens go through it.
- **`tcp_state` dropped:** the eBPF sensor always has packets on this path, so handshake times
  already come from the flow tracker (step 2).
- **Where it's offered:** on every Linux build, not only while the eBPF sensor runs (the sensor
  choice is made after modules start). Where eBPF can't load, `runqlat` is a health warning and
  `tcp_retransmit` silently leaves retransmits to `sock_diag`; macOS and Windows have no host and
  no warning.
- **`kperf.runq_latency_us`** (section `sched` = `log`; `runq_scope = "scribed"` default, `"all"`,
  live: a change reloads the probe): per interval, cumulative `{le}` for `le` = 2, 4 … 131,072 µs
  (17 series, counts of wakeup-to-run times below `le`) and `{stat = p50 | p99}` (the upper bound of
  the bucket the quantile falls in); nothing for an interval without wakeups. The probe uses
  `tp_btf/sched_wakeup`, `sched_wakeup_new` and `sched_switch` (a preempted task waits from the
  switch); `targ_tgid` in read-only data selects scribed's process.
- **`kperf.retrans` on Linux with the probe:** its events (data and SYN retries, also on
  connections that closed between ticks) replace the `tcpi_total_retrans` growth while it is open;
  events of accepted connections and loopback are left out as before. Lost events are a warning
  for that interval.
- **Checked:** decoding and the ring-buffer consumer on every system
  (`sensor-linux/tests/functional/probes.rs`); kperf against a fake host
  (`module-kperf/tests/functional/probes.rs`, `FakeProbeHost` in test-support); the module host
  gives the probe host only to `Bpf` modules. Privileged `sensors::kperf_probes_load_and_read`
  (sensor conformance, kernel matrix and the Ubuntu job of Sensor tests): both probes load, read
  and load again after a drop, a SYN retry to `192.0.2.1:9` arrives as an event, a foreign tgid
  sees no wakeups. Passed as root with every capability on Linux 6.18 arm64 (Apple container) and
  on the kernel matrix 5.8, 5.15, 6.1, 6.18 x86_64 plus the Ubuntu runner (Sensor tests run
  `49671527709`, after the 5.8 fix; Tests run `49666949410` green on all three systems). Not yet
  run: reading after the keeper hand-off as `[daemon] user`.
- **Not done in step 4:** the macOS root helper serving `tcpstat` (step 1's decision) moves to its
  own step.

**Step 3, Windows (2026-12-15):** `kperf.retrans` per host from Kernel-Network events.

- **Sensor:** the ETW session also takes ids 14 / 30 (data retransmitted) and 16 / 32 (SYN retried,
  *Reconnect attempted*), same leading fields as the connect events (`NetKind::TcpRetransmit`,
  `TcpReconnect`), with or without Npcap. Each becomes one `FlowKind::Retransmit` observation
  (`src` → `dst`, pid, no process path) sent through the joiner without waiting for a process,
  so it stays behind its connection's held `NewFlow`. Never a flow: not judged, counted or stored.
- **Module API:** `FlowHook::on_retransmit(&Retransmit { local, remote })`, no-op by default,
  called by the pipeline; a panic switches the module off, as for `on_dns`. Additive.
- **kperf:** per connection and interval the number of events (≤ 65,536 connections, further ones
  left out), named from the flow map (names unused for about an hour forgotten, at least 2 ticks)
  else the remote IP; loopback left out. SYN retries count like data retransmits (Windows counts
  both in `SegmentsRetransmitted`; Linux dumps only established sockets, so its SYN retries are
  missed until step 4).
- **`kperf.retrans` semantics, both systems:** one value per connection that retransmitted in the
  interval (Windows knows no others), so `count` is the number of such connections and a host with
  no retransmits has no `retrans` series. Linux drops its zero values to match; `srtt_ms` keeps
  every open connection. Windows still has no `srtt_ms` (question 2).
- Run on Windows 2026-12-15: Tests run `49653550785` (Windows tests built and passed) and Sensor
  tests run `49653556148` (the ETW session starts with the retransmit ids in its event filter and
  conforms). No end-to-end check yet that a forced retransmit reaches `kperf.retrans`.

**Step 2 (2026-12-15):** handshake and DNS timing, tier 2 aggregation.

- **Names:** one metric per measure with a `stat` label (`count`, `p50`, `p90`, `max`):
  `kperf.connect_rtt_ms {host, stat}` (plus `process` with `by_process`) and
  `kperf.dns_ms {resolver, stat}`. Percentiles by nearest rank. A query for one host returns all
  four statistics, and the manifest keeps its one-dot rule.
- **Where the times come from:** the pcap flow tracker (also behind the Linux socket filter, which
  keeps incoming SYN-ACKs) sets `Observation::handshake` on a TCP `NewFlow`: from the client's
  first SYN to the first SYN-ACK (a retried SYN counts from the first; a repeated SYN-ACK is
  ignored; no SYN-ACK, no time). `Observation::dns_rtt` on a `DnsResponse`: from the query with the
  same client, resolver and DNS id (QR bit checked), first sending if retried, each query timed
  once, at most 5 s old and 4,096 waiting (`DNS_TTL`, `DNS_PENDING`; with the table full, expired
  queries are dropped first, else the new one isn't timed). ETW without Npcap: neither.
- **Hooks:** `FlowContext` gains `handshake` (and `FlowContext::of(&Observation)`); `FlowHook`
  gains `on_dns(&DnsTiming { resolver, rtt })`, a no-op by default, called by the pipeline for
  timed answers (which stay out of `on_flow`); a panic there switches the module off like one in
  `on_flow`. Additive: `API_VERSION` and the schema are unchanged.
- **Hosts** are keyed as the policy keys them (host name in lower case, else the destination IP).
  Per interval at most 10,000 keys (more go straight to `(other)`) and 4,096 kept timings per key
  for the percentiles; `count` and `max` see every timing.
- **Config:** `hosts` (default true), `top_hosts` (1–200, default 20; per metric, so DNS resolvers
  too) and `by_process` (default false) stay from 3.1, all live; tier 2 is reported only while
  `sections.net = "log"`. Hibernation and a change of `by_process` drop the interval so far.

**Step 7 (2026-12-16):** live view. The section model with `off` / `demand` / `log` and its config
check came with step 1; this step adds the live stream and opening on demand.

- **Interface (additive):** module-api `Live { frame(viewer, views, now) -> Result<LiveFrame,
  String>, leave(viewer, now), idle(now) }`, `Module::live()` (default `None`), `LiveFrame {
  samples: Vec<MetricSample>, notes }`, `LIVE_MIN_STEP` 250 ms, `LIVE_MAX_STEP` 10 s,
  `LIVE_DEFAULT_STEP` 1 s, `LIVE_LINGER` 10 s. Generic rather than `Kperf.Live`: the API call is
  `WatchModule(module, views, every_ms)` streaming `LiveFrame { ts_ms, samples, notes }`, so other
  modules can offer views without their own service. `API_VERSION` stays 1.
- **Daemon:** the stream task asks the main loop for a frame every step (`Command::Live`), like
  `Describe`; viewer ids come from a counter; a guard sends `Command::LiveLeave` however the
  stream ends (client gone, daemon stopping, error). The first frame is taken before the call
  returns, so a refusal is the call's status (`NOT_FOUND`, `UNIMPLEMENTED`, `INVALID_ARGUMENT`,
  `FAILED_PRECONDITION`); a later refusal (a reload turned the section off) ends the stream with
  it. The module host calls `idle` on every main-loop tick (1 s); a panic in a live view turns the
  module off like a panicking hook. Read access, like `QueryMetrics`: what a viewer can open is
  only what the config allows (`perf = true`, a section not `off`).
- **kperf (`live.rs`):** views are sections; this version serves `net`, `sched`, `cpu` (tier 1
  counters, perf counters with cgroups, drops by reason), the others are refused as "no live view
  in this version", `off` ones as off, none given = every servable one not `off`. Each viewer
  keeps its own previous readings, so rates are since its own last frame (the first frame has none
  and says so). The perf counters and drop probe for live views are separate from the logged ones
  (a viewer never shortens an interval), opened for the union of the viewers' sections and
  reopened when that union changes (every viewer's perf rates restart then); closed `LIVE_LINGER`
  after the last viewer left, or when a viewer stopped asking for 20 s. At most 8 viewers. Pause
  (hibernation) and stop close everything; a paused module answers with a note. `Privilege::Bpf`
  is declared when `perf = true` and `net`, `sched` or `cpu` isn't `off`, so live views can open
  probes with nothing logged. Per-host values and `runqlat` stay per interval; the last 20 opens
  or execs of 12.1 come with those sections (steps 9–10). `details` gains `live { viewers, perf,
  skb_drop }`.
- **CLI:** `scribe kperf live [section …] [--every 1s] [--frames N] [--json]`: on a terminal each
  frame redraws the screen, otherwise frames follow each other; `--every` takes `250ms`–`10s`.
  The TUI and desktop pages (step 11) use the same stream.
- **Checked:** kperf functional tests with a fake reader and probe host (section choice, per-viewer
  rates, opening and lingering, reopening for a wider union, the cap, pause); the module host's
  errors and a panicking live view; an integration test through the API against a real scribed
  with kperf (frames at 250 ms, the leave reaching the module, every refusal); a CLI scenario test
  on the mock API. Not yet checked: a live view opening the perf probe through the keeper after
  scribed dropped root.

**Step 8 (2026-12-16):** timed captures.

- **A capture is a live view that scribed stores.** The module host keeps one capture at a time
  (`modules/host/capture.rs`): it asks the module's `Live` view for a frame every step as a viewer
  of its own (ids from `u64::MAX` down, apart from the API's), adds the label `capture = <id>` and
  writes the samples through the module's own emitter. Nothing is kperf-specific: module-api adds
  `CAPTURE_MIN_STEP` 250 ms, `CAPTURE_MAX_STEP` 60 s, `CAPTURE_MAX` 1 h and two `Live` methods
  with defaults, `capture_max()` (`None`: no captures) and `series(views)` (samples per frame,
  for the estimate). The id is the start as `YYYYMMDD-HHMMSS` UTC (`-<n>` added if two start in
  the same second). The first frame is the baseline (no rates), so a window of N steps stores N
  frames.
- **Listing without a table of its own:** when a capture ends (window passed, `StopCapture`,
  hibernation, scribed stopping, or the module refusing a frame after a reload) the host stores one
  summary sample `<module>.capture`, value = rows stored, labels `capture`, `views`, `every_ms`,
  `for_ms`, `started_ms`, `state` (done / stopped / hibernated / failed). `ListCaptures` reads
  those back (default 30 days, at most 1,000) and adds the running one and the last 20 that ended
  since scribed started (kept in memory until their summary is stored). Who stopped one and why
  one failed are only in the in-memory list and the log.
- **API:** `StartCapture(module, views, every_ms, for_ms, dry_run)` and `StopCapture` are control
  calls (refusals audited like the others), `ListCaptures(module, since_ms)` a read call. A task
  started by `StartCapture` sends a step to the main loop every `every_ms` until the host says the
  capture ended; it doesn't depend on the client staying connected. `ALREADY_EXISTS` names the
  running capture and when it ends.
- **kperf:** `capture_max` (default 10m, 1s–1h; `details.capture_max_s`); `series`: `net` 7 + 6
  per interface (from the last reading, else `max_interfaces`) + 12 drops with perf, `sched` 2 (+2
  with perf), `cpu` with perf 3 + 3 per cgroup.
- **CLI:** `scribe kperf capture [section …] [--every 1s] --for D [--yes] [--json]` first asks for
  a dry run and prints the estimate; over 100,000 rows it asks on a terminal and otherwise needs
  `--yes`. `--stop` ends the running one. `scribe kperf captures [--since 30d]`; `scribe metrics
  show <name> --capture <id>` (all of it unless `--since`). `--pid` of 12.2 is left out: no
  section counts per process yet (it comes with the sections that do, steps 9–10).
- **Found:** the integration tests' daemon was resolved without the config text, so every module
  ran with its defaults whatever the test wrote (`load_settings` sets `Settings.text`; the
  harness didn't). Fixed in the harness (`module_settings` is now exported); the earlier tests
  didn't depend on module settings.
- **Checked:** the module host with kperf and a fake reader (estimate, one at a time, a sample per
  step with its label, the summary read back, stop, hibernation, every refusal); kperf's estimate
  and `capture_max` check; an integration test against a real scribed (250 ms for 1 s, rows equal
  to the samples stored, the summary stored, busy and stop errors); CLI scenario on the mock API
  (estimate line, the 100,000-row rule, list, stop, `metrics show --capture`).

**Step 9 (2026-12-16):** `cpu`, `mem` and `disk` from the OS tables.

- **Loggable now:** `net`, `sched`, `cpu`, `mem`, `disk`; `cpu = "log"` no longer needs `perf =
  true` (the config error is gone): without perf it logs `kperf.cpu_util`, with perf also the PMU
  ratios and scribed's own cost as before. Live views and captures serve all five.
- **Snapshot:** `cpu: Option<CpuTimes { busy, total }>` (any unit; I/O wait is idle), `mem:
  Memory { minor_faults, major_faults, swap_in, swap_out, pressure, available }`, `disks:
  Vec<Disk { name, reads, writes, read_bytes, write_bytes, busy_ms, io_time_us }>`, all
  cumulative except pressure and available; disks with some I/O, at most `MAX_DISKS` 16 by name,
  like interfaces (no config key).
- **Series:** `kperf.cpu_util` (%), `kperf.page_faults {kind}`, `kperf.swap_in`, `kperf.swap_out`
  (pages/s), `kperf.mem_pressure` (Linux PSI `memory some avg10`), `kperf.mem_available_mb`,
  `kperf.disk_iops` / `kperf.disk_mb {disk, dir}` (MB = 2^20), `kperf.disk_util {disk}` (Linux
  `io_ticks`), `kperf.io_latency_ms {disk, stat = avg}` (total time / operations; step 10 adds
  `p50` / `p99` from the block probes under the same name).
- **Linux:** `/proc/stat` `cpu` line; `/proc/vmstat` `pgfault` (includes major) − `pgmajfault`,
  `pswpin`, `pswpout`; `/proc/meminfo` `MemAvailable`; `/proc/pressure/memory`; `/proc/diskstats`
  for devices with `/sys/block/<name>/device` (partitions, dm and md volumes have none, so their
  I/O isn't counted twice) except loop / ram / zram.
- **macOS:** `host_statistics(HOST_CPU_LOAD_INFO)` (32-bit ticks); `host_statistics64(HOST_VM_INFO64)`:
  major = `pageins`, minor = `faults − pageins`, swap = `swapins` / `swapouts`, available =
  `hw.memsize` − pages × (internal − purgeable + wired + compressor), as Activity Monitor's
  "Memory Used"; no memory pressure (`kern.memorystatus_level` is a different measure). Disks from
  IOKit: each `IOBlockStorageDriver`'s `Statistics` (operations, bytes, total time in ns), named
  by its child media's `BSD Name`; raw IOKit / CoreFoundation FFI, no crate. Mounted disk images
  appear as disks too.
- **Windows:** `GetSystemTimes` (kernel includes idle), `GlobalMemoryStatusEx`; the PDH query that
  had the processor queue now also holds `\Memory\Page Faults/sec`, `Page Reads/sec`, `Pages
  Input/sec`, `Pages Output/sec` and `\PhysicalDisk(*)\` reads, writes, bytes each way and `Avg.
  Disk sec/Transfer`, all read **raw** (`PdhGetRawCounterValue` / `PdhGetRawCounterArrayW`: the
  first value is the count since boot; the average timer's first value is total time in
  `PdhGetCounterTimeBase` units), so live views reading between ticks don't disturb an interval.
  Major faults = page reads (read operations for hard faults), minor = the other faults; swap =
  pages in / out (paging file and mapped files alike). `_Total` is left out.
- **Stalls:** with a PMU the `perf` probe also tries two optional pairs, (`frontend_cycles`,
  `stalled_frontend`) and (`backend_cycles`, `stalled_backend`) (`PERF_COUNT_HW_STALLED_CYCLES_*`,
  each with its own cycles so a PMU with one gets its ratio); a pair that fails to open is left out
  without a warning (most Intel CPUs have neither). Series `kperf.stalled_frontend_ratio`,
  `kperf.stalled_backend_ratio`. Not checked on hardware here: the container and runners have no
  PMU.
- **Estimates:** a frame's series: `cpu` 1 (+5 ratios and 3 per cgroup with perf), `mem` 6,
  `disk` 6 per disk; `--check-config`'s rows a day add 1 / 6 / 12 (two disks) per logged section
  and 22 instead of 20 with perf.
- **Checked:** parsers on fixtures for each system (the Windows arithmetic runs everywhere; the
  module is no longer `cfg(windows)`, only its calls are), rates (shares, a disk going back, a new
  disk, the cap), the module logging the three sections and showing `mem` / `disk` live without
  perf, the stall ratios with a PMU that has one pair, and the real readers: macOS (disk0, 9.8 GB
  available), the Linux container (`vda`–`vdc`; no PSI there), Windows on the CI runner.

**Step 10 (2026-12-16):** kernel probes and tracepoint counts (spec 12.1), Linux only.

- **Probes** (module-api `probe`, now nine): `syscalls` (`tp_btf/sys_enter` counts by number into
  512 slots, slot 511 for higher numbers; `sys_exit` counts returns in −4095…−1 as errors),
  `opens` (`tracepoint/syscalls/sys_exit_openat`, plus `sys_exit_open` and `sys_exit_openat2`
  where tracefs lists them; arm64 has no `open`), `block_io` (`tp_btf/block_rq_issue` stamps the
  request in an LRU hash of 10,240, `block_rq_complete` adds log2 µs and log2 KiB; the issue
  tracepoint took the queue as its first argument before 5.11, so there are two programs and Rust
  picks one by `uname` release: a ctx offset that depends on a run-time value is refused by the
  verifier), `proc_events` (`sched_process_exec`, `sched_process_fork`, `signal_generate` by
  signal number) and `tracepoints` (perf `PERF_TYPE_TRACEPOINT` counters, one per allowlisted
  name and CPU, ids from tracefs on the privileged side; keys `<sys>:<name>`, `missing/<name>` =
  errno).
- **Maps:** per-CPU arrays (`BPF_F_MMAPABLE`, one entry per possible CPU, sized at load), so no
  atomics; read through mmap. Programs per CPU in a 256-slot table hashed by `comm` (FNV-1a, 4
  probes, then `(other)`); the module merges them by name. System call names from libc's `SYS_*`
  for x86_64 (360) and aarch64 (302), else `syscall_<n>`.
- **Module:** a logged section opens its probe at start (and on reload), closed while
  hibernating; a live viewer's sections open theirs on demand like perf. `fs`, `syscalls`,
  `tracepoints` other than `off` on another system is a config error (`KperfModule::as_linux`
  tests it anywhere). `[modules.kperf.tracepoints] allow` (≤ 32, `subsystem:name` of lower-case
  letters, digits, `_`), default `skb:kfree_skb`, `tcp:tcp_retransmit_skb`,
  `sched:sched_switch`. `fs` also logs `kperf.dirty_mb` / `writeback_mb` from `/proc/meminfo`.
- **Series:** see section 12.1's table; busiest 10 names and 5 programs per interval, the rest as
  `(other)`; `io_latency_ms {stat = p50 | p99}` over all disks next to step 9's per-disk `avg`;
  buckets reported up to 2^24 µs and 2^14 KiB.
- **Estimates:** frames: `syscalls` 19, `fs` 8 + 2, `disk` 40 more, `sched` 20 more, one per
  tracepoint; `--check-config` rows a day add the same for logged sections on Linux.
- **Verifier:** Ubuntu's clang 18 on CI dropped `slot & 63` in `proc_signal` once it could prove
  `slot < 64`, then indexed with the raw signal number: "R0 unbounded memory access" on every
  kernel (Sensor tests `49898926600`; the container's build loaded). Indexes taken from a
  tracepoint argument go through `bounded()`, an empty `asm volatile` before the mask. On 5.8 and 5.15
  the verifier also refused `block_complete`'s clamped histogram slot ("unbounded min value",
  Sensor tests `49901532758`); `clamped()` masks to 32 through the same barrier before clamping.
- **Checked:** map decoding on any system, sample arithmetic, the module opening probes for logged
  and watched sections; the probes on kernel 6.18 arm64 in the privileged container (with tracefs
  mounted; without it `opens` fails to attach and a tracepoint reads as missing, both reported).

**Step 11 (2026-12-16):** the summary (12.4).

- **Counters** (`summary.rs`, `COUNTERS`): `cpu` cpu_pct, ipc, cache_miss_pct; `sched`
  runq_p99_ms, ctx_switches, execs; `syscalls` syscalls, top_syscall (label `name`), error_pct;
  `fs` opens, open_errors, **dirty_mb** (page-cache hit % isn't measured: `cachestat` needs
  kprobes, and `/proc/vmstat` has no hit count); `disk` iops, mb (summed over disks and
  directions), io_p99_ms (the block probe's p99, else the slowest disk's `avg`); `net`
  retrans_pct, connect_p50_ms (the hosts' p50 weighted by their count), dns_p90_ms (the slowest
  resolver's p90); `mem` available_mb, major_faults, pressure_pct; `tracepoints` the three
  busiest (`top`, label `name`). All as `kperf.summary {section, counter[, name]}`; a counter
  without a source is missing, never 0.
- **Live:** the view `summary` of `WatchModule` (also for captures): a frame of every section
  that isn't `off`, opened like `scribe kperf live` with no sections, turned into the summary;
  run-queue, connect and DNS values come from the last interval (`PER_INTERVAL`). A note
  `sections off: …` names the off ones. `series` for a capture: 3 per section that isn't off.
- **Logged:** `summary = "log"` (default) or `"off"` (`demand` is refused): each interval, the
  summary of the sections on `demand` from the system tables' samples (cpu 1, disk 3, net 1, mem
  3: perf and probes only serve logged or watched sections). Logged sections aren't repeated.
  `--check-config` adds those rows (7 with the default sections: 180,000 → 190,080 a day at 60 s).
- **CLI:** `scribe kperf summary [--watch] [--every 1s] [--json]`: prints once the first frame
  with rates arrives (at most 3 frames), or every frame with `--watch`; a row per section, `off`,
  `—` for a missing counter.
- **Not here:** the TUI page `Kperf` and the desktop view `kperf` need the UI of phase 16 (none
  exists yet; `ui/` holds only its plan); ui-spec records what they read. The mockups show step
  11's counters (fs: dirty MB, disk p99 source, what is logged).
- **Checked:** the counters from fixed samples (missing stays missing, `(other)` is never top,
  weighted median, slowest resolver), the live view (first frame empty, off note, series),
  logging (demand only; `summary = "off"`; `demand` refused), the CLI table.

**Step 12 (2026-12-16):** the macOS root helper serves `struct tcpstat` (step 1's decision, moved
out of step 4).

- **Helper:** a fourth request `TcpStats` without input: `sysctlbyname("net.inet.tcp.stats")` as
  root, the bytes copied back (at most `MAX_RAW`, 4 KiB; `struct tcpstat` is under 1 KiB). The
  helper parses nothing.
- **To the module:** through the probe host, as on Linux, rather than a new channel: probe
  `tcp_stats` giving `ProbeReading::Raw`, served by `HelperClient::probe_host` (the daemon passes
  it as `ServeOptions::probes` when the helper runs, i.e. started as root with `[daemon] user`).
  Modules get it by declaring the new `Privilege::RootCounters`; kperf does on macOS with `net`
  not `off`. The helper's host knows nothing else (`Unknown`), so on macOS kperf hands it to no
  other probe (runq, perf, step 10's): those keep "not on this system".
- **kperf:** opens `tcp_stats` before the first reading, then each reading (ticks and live views)
  takes sent, retransmitted, connect drops and timeouts from it when it parses (`parse_tcpstat`;
  zeros still mean none). A refused open or failing read leaves the direct `sysctl` values (zeros
  → none as before) and says why in `scribe kperf status` (`probes.tcp_stats`: `loaded`, `failed:
  …`, `no root helper: read directly` when scribed runs as root or by hand); closed on
  hibernation.
- **Checked:** the protocol with a fake root side (struct handed over, oversized and failing
  answers, unknown probes refused); kperf with a fake host (rates from the helper's struct, nothing
  asked with `net = "off"` or off macOS, a refused helper keeps the rest logging); the real helper
  as root (`helper::the_root_helper_reads_tcp_statistics`, ignored; Sensor tests run it on macOS;
  passed locally with sudo on macOS 27.2, 2026-12-16).

**Step 13 (2026-12-17):** section 9's remaining tests and `scribe-load --kperf` (12.5).

- **Scenario** (`tests/scenario/kperf.rs`, SCN-28): a generated capture, `kperf_three_hosts`
  (fixtures can now give each frame its own time, `Fixture::times_ms`, `write_pcap_at`): three
  lookups of `a.example.com`, `b.example.com` and `slow.example.net` (answers in 8, 20, 12 ms),
  then four TLS connections (12 and 14 ms; 18 ms; 250 ms after a retried SYN). Replayed through
  the pcap flow tracker and the daemon's `Pipeline` into kperf; the retransmits are injected as
  three `FlowKind::Retransmit` observations on the slow connection, as the Windows sensor reports
  them (packet capture doesn't detect retransmits). One tick: exactly five series (handshakes per
  host, DNS per resolver, retransmits for the slow host only) with their count / p50 / p90 / max,
  and the interval's system rates. A Rust test rather than a `testdata/scenarios/` file: those
  describe policy outcomes, and their format has no metrics.
- **Smoke** (`tests/smoke/kperf.rs`, SMK-17, Unix): the real `scribed` with kperf enabled. Two
  logged ticks would take at least 20 s (the 10 s interval floor) against the 6 s smoke limit, so
  the test reads three frames of `scribe kperf live --every 250ms --json net` instead: the same
  readers, first frame empty, then interface counters (every system has them without root) as
  finite rates, no error in the log. Windows runs scribed's API over a named pipe and the other
  scribed smoke tests are Unix-only as well; Windows' readers are checked by the functional test
  of this system's own reader.
- **Load** (`scribe-load --kperf <sections>`, `--kperf-interval`, default 10 s): kperf beside
  the generated traffic, the sections named logged and every other one off (`default`: kperf's
  own defaults); the report adds kperf's stored metric rows. A section's cost is the CPU
  difference against a run without `--kperf`. INT-21b runs two virtual minutes of it.
- **Measured** (macOS 27.2.1, M2 Max, release, 50 new flows/s, 10 s interval): 1.49 % with the
  defaults, 1.48 % with every OS-table section logged, against 0.96–1.41 % without kperf: within
  the spread, NFR-2 holds. Linux (2026-12-18, bare-metal i9-14900KF, kernel 6.8, as root so the
  probes load, release, 50 new flows/s, 10 s interval): 1.2–1.4 % without kperf (three runs),
  1.5 % with the defaults (180 rows), 1.8 % with every section including the `fs`, `syscalls`
  and `tracepoints` probes (730 rows); nothing lost; NFR-2 holds. The probes' in-kernel time runs
  in the traced programs and isn't in scribed's figure.
- **Left:** per-host srtt on macOS and Windows (later, section 11). The manual PMU check was
  done 2026-12-18 (section 11, question 6).

**Multiplexing fix (2026-12-18, found by the PMU check).** `sensor-linux::perf` read cumulative
counts and scaled them by the cumulative `time_enabled / time_running`. When multiplexing starts
after a while (another program takes counters), that factor rises and the difference between two
readings re-scales the whole history too, pulling each interval's ratios towards the history's.
Now each CPU's group keeps its previous reading (`Scaled`) and adds what was counted since, scaled
by that span's own times; a span that ran under 10 % gives no values and carries over into the next
reading. `scribe kperf status` also prints `perf: counters … · PMU … · drops …` when `perf = true`
(the PMU state was only in `--json`).
