# Kernel metrics module (`kperf`) — draft spec

**Status:** Draft (2026-12-01), plan phase 15. Every value here is **Proposed** until the phase starts.
Supersedes the short example in [specs.md](specs.md) 7.4.8.

## 1. Purpose

scribe already knows *who* talks to *which host*. `kperf` adds *how well*: connection quality per
remote host (handshake time, retransmissions, DNS response time) and a few system-wide network and
scheduler counters, so a user can tell "this app is slow because that host is slow or lossy" from
"this computer is overloaded".

It is a `Source` module ([specs.md](specs.md) 7.4): it emits `MetricSample`s (`kperf.<name>`,
labels, value) that go to every sink taking `metric` events. It never alerts by itself (section 8).

Out of scope: per-packet tracing, bandwidth accounting per flow (byte counts already come with
flow closes), disk and memory metrics, anything needing a kernel driver or a private Apple API.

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
| `kperf.retrans {host}` | Retransmitted segments per remote host: Linux eBPF tracepoint `tcp:tcp_retransmit_skb` (has the 4-tuple); else `sock_diag` `tcp_info.tcpi_total_retrans` at close; macOS `net.inet.tcp.pcblist_n` (`xtcpcb_n` retransmit fields, to check); Windows Kernel-Network retransmit events (ids 14 / 30, to verify) | Linux, Windows; macOS if the pcblist fields hold up |
| `kperf.srtt_ms {host}` | Smoothed RTT of open connections: Linux `sock_diag` `tcp_info.tcpi_rtt` (no privileges needed for the caller's own namespace); macOS `xtcpcb_n` `t_srtt`; Windows `GetPerTcpConnectionEStats` (Path) — needs collection switched on per connection, admin only (open question 2) | Linux, macOS; Windows open |

Aggregation: per interval and host, the module emits `count`, `p50`, `p90` and `max` as separate
series (`kperf.connect_rtt_ms.p50 {host}` …), not every sample. **Cardinality cap:** only the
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
| Crate | `crates/module-kperf` (`scribe-module-kperf`), feature `kperf` on `scribe-daemon`, **not** built by default at first |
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

The config check refuses `runq = true` on macOS / Windows and when the eBPF sensor isn't in use,
naming the reason (same style as the existing "module not built" errors).

## 4. `ProbeHost` (Linux)

`ProbeHost` is named in [specs.md](specs.md) 7.4 and the conventions ("only through the sensors'
`ProbeHost`, loaded in the privileged part") but doesn't exist yet. Proposal:

- **Fixed probes, no module bytecode.** The probe programs live in `crates/sensor-linux/src/bpf/kperf.bpf.c`
  next to `scribe.bpf.c`, built the same way (clang, CO-RE, libbpf-rs skeleton). A module asks for
  probes **by name** (`runqlat`, `tcp_retransmit`, `tcp_state`); it can't load its own BPF. This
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
- `scribe kperf status` (module service) — which tiers run, which sources failed, series count
  after the cap, probes loaded.
- `scribe hosts` gains an optional `rtt` / `retrans` column when kperf is enabled (`--quality`).
- `scribe daemon status` per-module section: interval, last tick, samples per tick.

## 7. Storage and retention

Metric samples go to every sink whose `events` include `metric` (the default `[]` takes all kinds),
so turning kperf on fills the default SQLite events sink. Proposal: when `kperf` is enabled and a
sink takes metrics with `retention = ""` or over 30 days, `--check-config` warns and suggests a
separate metrics sink with `retention = "7d"`. Rough size on SQLite: ~60 bytes per sample →
under 30 MB a day at the cap, typically a few MB.

## 8. Policy and alerts

`kperf` emits no alerts and no policy signals in this phase. Possible later (open question 3):
health checks such as `kperf.retrans_high` (system retransmit ratio over 5 % for 5 intervals) shown
in `scribe daemon health`, not as connection alerts.

## 9. Tests

| Tag | What |
|---|---|
| functional | Parsers for `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/dev`, `/proc/pressure/cpu` from text fixtures; macOS `tcpstat` / Windows `MIB_TCPSTATS2` from byte fixtures; rate computation incl. counter wrap and reset; percentile and top-N with `(other)`; config checks |
| functional | Flow tracker: handshake time from a SYN / SYN-ACK fixture; DNS rtt from query / response pairs; missing SYN-ACK → `None` |
| integration | Module conformance (`scribe-module-conformance`); `ManualClock` ticks into a `MemoryStore` sink; `metrics()` query in both storage conformance suites |
| scenario | A replayed capture with three hosts (documentation addresses, `example.com` names), one with injected retransmits and a slow handshake: expected series and values |
| smoke | `scribed` with `kperf` enabled for two ticks on each CI system: tier 1 series present, no errors |
| privileged (Linux, Sensor tests) | `runqlat` and `tcp_retransmit` probes load under the keeper as `[daemon] user`, on the kernel matrix (5.8 – 6.18) |
| privileged (Linux, Sensor tests) | perf counters opened by the keeper as `[daemon] user`: software and tracepoint counts move under load; hardware series absent without a PMU (container, virtme-ng guests) and present where one exists |

New fixtures go through `crates/test-support/src/fixtures.rs` (`gen-fixtures`); never real traffic.

## 10. Steps and effort

| Step | Work | Days |
|---|---|---|
| 1 | Crate, config, tier 1 on Linux / macOS / Windows, rates, cardinality cap, module conformance | 2–3 |
| 2 | Handshake and DNS timing in the flow tracker (core field, pcap and eBPF paths), tier 2 aggregation | 2–2.5 |
| 3 | Retransmits and srtt per host: `sock_diag` (Linux), `pcblist_n` (macOS), Kernel-Network 14 / 30 (Windows) | 2–3 |
| 4 | `ProbeHost`, `kperf.bpf.c` (`runqlat`, `tcp_retransmit`, `tcp_state`), keeper hand-off, kernel matrix | 2.5–3.5 |
| 4b | perf events (section 2.4): software, tracepoint and hardware counters opened by the keeper, self counters, `skb_drop` probe with reasons, cgroup counters; tests with and without a PMU | 1–1.5 |
| 5 | Metric query in the storage API, `scribe metrics`, `scribe kperf status`, `hosts --quality`, docs | 1.5–2 |
| | **Total** (≈ 2,100 prod LOC incl. ~330 C, ≈ 800 test) | **11–15.5** |

Slightly above the earlier 8–12 day guess because of the storage query and `ProbeHost`, which
didn't exist when that guess was made.

## 11. Open questions

1. **Default on?** Proposed: built by default after one release, enabled only by the user (it
   writes a lot of rows).
2. **Windows srtt:** `GetPerTcpConnectionEStats` needs `SetPerTcpConnectionEStats` (Administrators)
   to start collection; `NT SERVICE\scribed` isn't an administrator. Options: skip srtt on Windows;
   or the ETW `Microsoft-Windows-TCPIP` provider if it carries RTT (to check).
3. **Health checks from metrics** (section 8): now or later?
4. **macOS `xtcpcb_n` fields:** verify retransmit and srtt fields are filled for other users'
   sockets without root on current macOS; if not, macOS keeps tier 1 + handshake time only.
6. **PMU on CI:** do GitHub's hosted Linux runners expose hardware counters? If not, the hardware
   path is tested only by hand on a bare-metal or vPMU machine.
7. **Debian / Ubuntu `perf_event_paranoid` 3–4:** does `CAP_PERFMON` still open system-wide
   counters there (check on the Ubuntu runner)? If not, `perf = true` is refused with that reason.
5. **Windows Kernel-Network retransmit event ids** (14 / 30 assumed from the classic kernel logger
   TcpIp events): confirm on the Windows runner before step 3.
