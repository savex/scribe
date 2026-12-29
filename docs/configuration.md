# Configuration

scribed reads one file, `scribe.toml`. You don't need one: with no file, or an empty one, every option
has a sensible default. Write down only what you want to change.

The full file with every default and a comment per option is [`config/scribe.toml`](../config/scribe.toml).
This page explains what the options are for.

## Where the file lives

scribed uses the first of these it finds:

1. `scribed --config <path>`
2. the `SCRIBE_CONFIG` environment variable
3. the system default:

| System | Config file | Data folder (`data_dir`) |
|---|---|---|
| Linux | `/etc/scribe/scribe.toml` | `/var/lib/scribe` |
| macOS | `/Library/Application Support/scribe/scribe.toml` | `/Library/Application Support/scribe` |
| Windows | `scribe.toml` next to `scribed.exe` | `data` next to `scribed.exe` |

After you edit the file, apply it with `sudo scribe daemon reset --config` (or restart scribed).
A few options, marked below, need a restart.

## Editing the file

There are two ways:

- **From the desktop app or the `scribe` command.** *Settings > Config > Edit* in the desktop app,
  or `scribe daemon config file > edit.toml`, change it, then `sudo scribe daemon config save
  edit.toml --base <fingerprint>` (the fingerprint is the one `scribe daemon config file --json`
  printed; `scribe daemon config check edit.toml` checks without saving). Secrets show as `<set>`;
  leave them so to keep them. scribed checks the change first, the file is replaced with comments,
  owner and permissions kept, and scribed reloads (and restarts when a change needs it). A file that
  changed since you read it is refused. `sudo scribe modules enable <id>` and `disable <id>` change
  `[modules] enabled` the same way and restart scribed.
- **In the file itself, with scribed stopped**, for the settings the first way refuses: `data_dir`,
  `[daemon] user`, everything in `[api]`, `[storage.state]`, the spool folder, each sink's kind,
  name, path, URL and TLS files, the log file and output, and secrets and secret references. They
  decide where your data goes and who may use scribed, so an administrator click in an app can't
  redirect them. Stop scribed, edit the file, start it again.

## How values are written

| Kind | Examples | Notes |
|---|---|---|
| time | `"45s"`, `"10m"`, `"1h"`, `"7d"` | `""` usually means "no limit" |
| size | `"512KiB"`, `"32MiB"`, `"2GiB"`, `"1%"` | A percentage is of total memory (for memory limits) or of the disk (for disk limits). |
| path | `"state.db"`, `"/var/lib/scribe/state.db"` | A short path is inside `data_dir`. On Windows use `'C:\scribe'` or `"C:/scribe"`. |

## The main choice: mode

```toml
mode = "learn"      # learn | caution | alert
```

| Mode | What scribed does |
|---|---|
| `learn` | Records every connection and learns the hosts your computer talks to. No alerts. Start here. |
| `caution` | Alerts when a new host looks suspicious (see [scores](#how-suspicious-is-a-host)), and on any unencrypted connection, even to a known host. |
| `alert` | Alerts on every host it hasn't learned. Strict; best once learning is done. |

A mode picked while scribed runs (`scribe mode caution`, or `m` in the apps) stays after a restart, and so
does the one `learn_for` ended in. The time left of `learn_for` is kept too, and goes on while scribed
is stopped. Another `mode` in scribe.toml replaces it.

`profile` names the list of known hosts in use (`"default"`). You can keep several lists, for example
one for work and one for home.

To leave learn mode on its own after a while:

```toml
[policy]
learn_for = "7d"     # learn for a week…
then = "caution"     # …then switch to caution
```

## Alerts: `[policy]`

| Option | Default | What it does |
|---|---|---|
| `dedupe_window` | `10m` | One alert per host and program in this time, not one per connection. |
| `threshold` | `50` | In caution mode, alert when a host's score reaches this (0–100). |

### How suspicious is a host: `[policy.scores]`

In caution mode each new host gets points for every sign below. The points are added up (at most 100)
and compared with `threshold`. Set a sign to 0 to ignore it.

| Sign | Points | Meaning |
|---|---|---|
| `raw_ip` | 60 | The program connected to an IP address without looking up a name first. |
| `unusual_port` | 30 | The port isn't in the usual list (below). |
| `high_entropy` | 50 | The name looks random, as some malware generates them (`x7k2q9vbz1.example.com`). |
| `new_tld` | 20 | An ending (`.xyz`, `.top`) your computer never used before. |
| `new_process` | 25 | A program that never connected anywhere before. |
| `threat_list` | 100 | The host is on one of your threat lists. |

Modules add their own signs, scored the same way, for example `"url.credentials_in_query" = 40`.

`[policy.usual_ports]` lists the ports that count as normal (web, mail, DNS, SSH, time).
`[policy.entropy]` sets how random a name must look: labels shorter than `min_label_length` are never
flagged.

### Threat lists: `[[policy.threat_lists]]`

Lists of known bad hosts or IPs. There are none by default, because downloading a list is itself
outgoing traffic. A list can be a local file (`path`) or a download (`url`, refreshed every `refresh`).
Formats: `domains`, `hosts` (hosts-file) or `ips` (IPs and ranges). For a download you can require an
exact checksum (`sha256`) or a signature (`minisign_key`). If a download fails, the last good copy is
used.

## Modules: `[modules]`

Extra features that can be turned on or off: `url`, `heartbeat` and `encdns` (on by default),
`tlsproxy` and `kperf` (off).

```toml
[modules]
enabled = ["url", "heartbeat", "encdns"]   # add "kperf" for kernel metrics
```

`[modules.heartbeat]` writes a numbered `heartbeat.beat` record when scribed starts and then every
`every` (default `60s`, between `5s` and `1h`, restart needed). In a central database, a computer
whose beats stop has stopped scribed (or lost its network), and a gap in the numbers means rows
were deleted. No beats are sent while scribed hibernates. See
[Many computers, one database](fleet-postgres.md#is-every-computer-still-reporting).

`[modules.encdns]` finds programs that look up names through encrypted DNS instead of the
computer's own resolver: DNS over TLS and DNS over QUIC (port 853, or the `dot` / `doq` protocol
names in the handshake) and DNS over HTTPS (a connection to a known resolver such as `dns.google`).
scribe can't read those lookups, so the hosts such a program then connects to may show up by
address only (`unresolved`); this module shows why. Each connection is noted on the flow and listed
by `scribe encdns list` (resolver, protocol, program, connections, last seen).

```toml
[modules]
enabled = ["url", "encdns"]

[modules.encdns]
builtin = true                           # built-in list of public DoH resolvers
resolvers = ["doh.example.net"]          # more names; each covers its subdomains
resolver_file = ""                       # or a file, one name per line
allow_processes = ["firefox", "/usr/lib/systemd/systemd-resolved"]

[policy.scores]
"encdns.resolver" = 40                   # alert-worthy in caution mode together with other signals
```

Programs not in `allow_processes` raise the signal `encdns.resolver`. It does nothing until you give
it a score, and, like every signal, it only counts for resolvers not on the baseline: once a
resolver is listed, its use is recorded but never alerted.

`[modules.url]` records the addresses of plain (not encrypted) web requests. Because addresses can
hold private data, `query` chooses how much is kept, shown for
`http://api.example.com/v1/users/1234?token=abc&lang=en`:

| `query` | Stored |
|---|---|
| `full` | `/v1/users/1234?token=abc&lang=en` |
| `redact_values` (default) | `/v1/users/1234?token=<redacted>&lang=<redacted>` |
| `strip` | `/v1/users/1234` |
| `path_only` | `/v1/…` |
| `hash` | `/v1/users/1234?<hash:a41f9c>` (repeats can be matched without storing values) |

Passwords in addresses (`user:password@`) are always removed. Encrypted (https) traffic shows only
the host name, unless it goes through the proxy below.

### Full addresses of encrypted requests: `[modules.tlsproxy]`

A program's https connections can't be read from outside. This module is a **proxy on your own
computer** instead: you point a program at it, name the hosts to look into, and scribed records the
method and full address of each request to them, with the program that made it. It is off, and
decrypts nothing, until you set it up:

```toml
[modules]
enabled = ["url", "heartbeat", "encdns", "tlsproxy"]

[modules.tlsproxy]
listen = "127.0.0.1:8899"         # this computer only; a change needs a restart
decrypt = ["example.com"]         # with subdomains; ["*"] = every host
never = ["bank.example.net"]      # never these, whatever `decrypt` says
```

Then let a program use the proxy and trust its certificate:

```bash
scribe tlsproxy ca > ~/scribe-ca.pem
```

```bash
curl --proxy http://127.0.0.1:8899 --cacert ~/scribe-ca.pem https://example.com/v1/users?token=abc
```

```bash
scribe tlsproxy list
```

| Program | Proxy | Certificate |
|---|---|---|
| Most command-line tools | `HTTPS_PROXY=http://127.0.0.1:8899` | `SSL_CERT_FILE`, or curl's `CURL_CA_BUNDLE` |
| Node.js | as its libraries support it | `NODE_EXTRA_CA_CERTS=~/scribe-ca.pem` |
| Python `requests` | `HTTPS_PROXY` | `REQUESTS_CA_BUNDLE` |
| Browsers and other apps | their own or the system's proxy setting (for https) | their own or the system's certificate store |

`SSL_CERT_FILE`, `CURL_CA_BUNDLE` and `REQUESTS_CA_BUNDLE` *replace* the certificates a program trusts:
hosts that aren't decrypted then need a file with the usual certificates and this one.

- **Stored:** time, method, address and program. `[modules.url] query` shortens the address as above
  (values are hidden by default). Headers, cookies and content are never stored.
- **Everything else passes through untouched**: hosts not in `decrypt`, and all of them while scribed
  hibernates.
- **The other side is still checked.** scribed verifies a host's real certificate by the system's
  rules before it decrypts, and refuses the connection when it is wrong.
- **Some programs won't work with it**: those that accept only their own server's certificate, and
  hosts that ask for a client certificate. The module's page in `scribe tui` and the desktop app counts them under
  `certificate_refused`; put them in `never`.
- **Trust it with care.** A program that trusts this certificate trusts whoever has its key. The key is
  made on your computer, readable by scribed only (`tlsproxy_ca.key` in the data folder), and never
  leaves it. Prefer trusting it in single programs over the whole system, and remove it from any
  store you added it to when you stop using the module: uninstalling scribe can't do that.
- **Turning the module off** stops the proxy: programs still pointed at it can't connect.
- Any program on this computer can use the proxy. It only takes https (`CONNECT`), and speaks
  HTTP/1.1 to decrypted hosts. Its connections show up as scribed's own, with a note naming the
  program.
- The certificate lasts two years; `scribe daemon health` says when it is about to end.

`[modules.kperf]` measures how well connections work: the handshake time, smoothed round-trip time
and retransmits per host, DNS answer times per resolver, and system-wide TCP, UDP and interface
counters. It can also log CPU use, memory (page faults, swap, memory available) and disk I/O, and
on Linux run-queue latency (how long programs wait for a CPU), system calls, file opens, disk I/O
times and sizes, programs started and signals, and tracepoint counts. It writes metric samples every
`interval`, read back with `scribe metrics show`, `scribe hosts
--quality` and `scribe kperf status`.

On macOS the system TCP counters (segments sent and retransmitted, connect drops, timeouts) are
shown to root only. scribed installed as a service runs as `_scribe` and asks its root helper for
them; started by hand as another user, it logs no TCP counters (UDP, interface and the other
sections still log). `scribe kperf status` shows where they come from under `tcp_stats`.

```toml
[modules]
enabled = ["url", "kperf"]

[modules.kperf]
interval = "60s"          # 10s to 1h
hosts = true              # per-host quality
top_hosts = 20            # busiest hosts per metric; the rest as "(other)"
by_process = false        # per host and program
runq_scope = "scribed"    # run-queue latency for scribed's threads, or "all"
perf = false              # Linux perf counters and packet drops; scribed's own cost
perf_hardware = "auto"    # with cpu = "log": hardware counters where the CPU has them, or "off"
perf_cgroups = []         # with cpu = "log": services to measure, e.g. ["system.slice/nginx.service"]
capture_max = "10m"       # the longest `scribe kperf capture`, at most 1h
summary = "log"           # the summary counters of sections on demand, every interval; or "off"

[modules.kperf.sections]
net = "log"               # off, demand or log
sched = "demand"          # "log" adds the load and, on Linux, run-queue latency
cpu = "demand"            # "log" adds CPU %; with perf = true IPC, misses, stalls, scribed's own cost
mem = "demand"            # "log" adds page faults, swap, memory available (and pressure on Linux)
disk = "demand"           # "log" adds I/O per disk: operations, MB, average time (and % busy on Linux)
fs = "off"                # Linux: file opens, failed opens, dirty and writeback pages
syscalls = "off"          # Linux: system calls per second, the busiest calls and programs, error share
tracepoints = "off"       # Linux: counts of the tracepoints in [modules.kperf.tracepoints]

[modules.kperf.tracepoints]
allow = ["skb:kfree_skb", "tcp:tcp_retransmit_skb", "sched:sched_switch"]   # at most 32
```

The `cpu`, `mem` and `disk` sections read the system's own tables and need no privileges:

| Metric | Linux | macOS | Windows |
|---|---|---|---|
| `kperf.cpu_util` (% of all CPUs busy; I/O wait counts as idle) | `/proc/stat` | `host_statistics` | `GetSystemTimes` |
| `kperf.page_faults {kind = minor, major}` per second | `/proc/vmstat` | page-ins are the major ones | `\Memory\Page Reads/sec` are the major ones |
| `kperf.swap_in`, `kperf.swap_out` (pages per second) | `pswpin` / `pswpout` | swap-ins / swap-outs | pages in / out (paging file and mapped files) |
| `kperf.mem_pressure` (% of time tasks waited for memory) | `/proc/pressure/memory` | — | — |
| `kperf.mem_available_mb` | `MemAvailable` | memory less what programs, the kernel and the compressor hold | available physical memory |
| `kperf.disk_iops`, `kperf.disk_mb {disk, dir = read, write}` (MB of 2^20 bytes) | `/proc/diskstats` | IOKit block storage statistics | PDH `PhysicalDisk` |
| `kperf.io_latency_ms {disk, stat = avg}` | yes | yes | yes |
| `kperf.disk_util {disk}` (% of time busy) | yes | — | — |

Disks are whole devices with some I/O (on Linux the ones `/sys/block/<name>/device` shows; not
partitions, loop or device-mapper volumes), at most 16, by name. Each logged section adds rows:
`cpu` 1 an interval, `mem` 6, `disk` 6 per disk.

On Linux, kernel probes add more. They need scribed to start as root (it keeps `CAP_BPF` and
`CAP_PERFMON`), kernel 5.8 or later (6.0 on arm64); `fs` and `tracepoints` also need tracefs
(`/sys/kernel/tracing`, mounted on most systems). `fs`, `syscalls` and `tracepoints` exist only
on Linux: elsewhere anything but `off` is a config error. A probe that can't load is a warning in
`scribe daemon health`, and the section's other values are still logged. Programs are named by
the kernel's short name (at most 15 characters), never a path or command line.

| Section | Metric |
|---|---|
| `sched` | `kperf.execs`, `kperf.forks` per second, `kperf.execs {program}` (5 busiest), `kperf.signals` and `{signal}` (10 most frequent) |
| `disk` | `kperf.io_latency_ms {stat = p50, p99}` over all disks, `kperf.io_latency_us {le}` and `kperf.io_size_kb {le}` (cumulative log2 buckets) |
| `fs` | `kperf.opens`, `kperf.open_errors` per second, `kperf.opens {program}`, `kperf.dirty_mb`, `kperf.writeback_mb` |
| `syscalls` | `kperf.syscalls` per second, `{syscall}` (10 busiest), `{program}` (5 busiest), `kperf.syscall_error_ratio` |
| `tracepoints` | `kperf.tracepoint {tracepoint}` per second for each name in `allow` (`subsystem:name`; one the kernel lacks is a warning) |

Names past the busiest are added up as `(other)`. Logged, these add about 20 rows an interval for
`sched`, 40 for `disk`, 10 for `fs`, 19 for `syscalls` and one per tracepoint.

With `perf = true`, Linux adds system-wide context switches and CPU migrations per second
(`sched = "log"`), packets the kernel dropped per second with the 10 most frequent reasons
(`kperf.skb_drops`, with `net = "log"`; one count, reason `unknown`, before Linux 5.17), and with
`cpu = "log"` instructions per cycle, cache and branch miss ratios, and the share of cycles
stalled in the front end and the back end where the CPU counts them (many Intel CPUs don't)
(only on a machine with a
performance-monitoring unit: bare metal or a VM with a virtual PMU; `scribe kperf status` says
`no PMU` otherwise) and scribed's own CPU time, context switches and page faults (also on macOS).
`perf_cgroups` (Linux, up to 16) adds the CPU time, context switches and, with a PMU,
instructions per cycle of each listed cgroup (`kperf.cgroup_cpu_ms {cgroup}` etc.): a systemd
service (`system.slice/nginx.service`) or a container's cgroup, as the path below
`/sys/fs/cgroup`. One that doesn't exist yet is a warning in `scribe daemon health` and is tried
again every 10 intervals. These need scribed to start as root (it keeps `CAP_PERFMON` and `CAP_BPF` for them). On Debian and
older Ubuntu kernels with `kernel.perf_event_paranoid` above 2, the counters are refused:
`scribe daemon health` names the setting; lower it to 2 yourself if you want them.

`scribe kperf live [section …] [--every 1s]` shows the same counters as they change, a
frame every step (250ms to 10s) until Ctrl-C, and stores nothing. It shows any section that is
`demand` or `log` (all of those without arguments; `off` ones are refused), with rates since its
own last frame. The probes a viewer needs (with `perf = true` the perf counters and drop probe;
on Linux the kernel probes of the sections above) are opened for it, also when nothing is
logged, and closed 10 s after the last viewer leaves; at most 8 viewers at a time. Per-host
values and run-queue latency stay per `interval`.

`scribe kperf summary [--watch] [--every 1s]` shows up to three counters from each section, a
row per section, `off` for a section that is off and `—` for a counter this system or setup
doesn't give (no PMU, no probe loaded):

| Section | Counters |
|---|---|
| `cpu` | CPU %, instructions per cycle, cache misses % (both with a PMU) |
| `sched` | run-queue p99 (with `sched = "log"`, from the last interval), context switches/s (perf), execs/s (Linux probe) |
| `syscalls` | system calls/s, the busiest one, failed % |
| `fs` | opens/s, failed opens/s, dirty MB |
| `disk` | IOPS, MB/s, I/O p99 (the Linux block probe; elsewhere the slowest disk's average) |
| `net` | TCP retransmits %, connect time p50 and DNS p90 (from the last interval, with `hosts = true`) |
| `mem` | available MB, major faults/s, memory pressure % (Linux) |
| `tracepoints` | the three busiest allowlisted tracepoints |

It reads the live view of every section that isn't off, so it opens the same probes a `scribe
kperf live` would, and prints once the first rates are in (about one step); `--watch` keeps
refreshing until Ctrl-C. `scribe kperf capture summary` stores those counters every step.

With `summary = "log"` (the default) kperf also stores these counters every `interval` as
`kperf.summary {section, counter}` for the sections on `demand`, from what the system's own
tables give: CPU %, the three disk ones, the retransmit share and the three memory ones. Logged
sections store all their series already, and the summary never loads a probe by itself. That's
up to 8 rows an interval (7 with the default sections); `summary = "off"` stores none.

`scribe kperf capture [section …] --every 1s --for 60s` stores the same frames for a while, a
sample per series every step (250ms to 60s), labelled `capture=<id>`, then stops by itself
(`--stop` ends it early; hibernation ends it too). `--for` goes up to `capture_max`. It first
prints about how many rows it will store and asks when that is over 100,000 (`--yes` skips the
question; without a terminal it is required). One capture runs at a time. `scribe kperf captures`
lists them with their id, sections, step and rows; `scribe metrics show kperf.ctx_switches
--capture <id>` reads one back. Captured rows follow the sink's `retention` like any metric.

kperf also checks the computer's health. `scribe daemon health` shows a check that failed for
`for_intervals` intervals in a row as `degraded: kperf.<check> (value)`; it clears after as many
clean ones. 0 turns a check off:

```toml
[modules.kperf.health]
enabled = true
retrans_ratio = 0.05      # kperf.retrans_high: share of TCP segments sent again (≥ 1,000 sent)
if_errors_per_s = 10      # kperf.if_errors: errors and drops per second, per interface
dns_p90_ms = 500          # kperf.dns_slow: DNS answers p90 (≥ 10 lookups)
cpu_pressure = 40         # kperf.cpu_pressure: % of time tasks waited for a CPU (Linux)
runq_p99_ms = 20          # kperf.runq_slow: run-queue latency p99 (Linux, sched = "log")
for_intervals = 5
```

The checks read the counters even when `net` or `sched` is only `demand`; `off` turns their checks
off too.

Each sample is one row in the history. How many depends on what is on:

| Part | Series per interval | Typical laptop | At the caps |
|---|---|---|---|
| System counters | 9 | 9 | 9 |
| Per interface | 6 | 12 (2 interfaces) | 96 (`max_interfaces` 16) |
| Per host | 12 | ~96 (~8 hosts) | 252 (`top_hosts` 20 + other) |
| Per resolver | 4 | ~8 | 16 |
| **Default** | | **~125** | **~375** |
| Run-queue latency (Linux, `sched = "log"`) | 19 | +19 | +19 |
| `perf = true` (drops, counters, own cost) | up to 20 | +~10 | +20 |
| Per cgroup in `perf_cgroups` | 3 | — | +48 (16 cgroups) |

| `interval` | Rows a day (typical / caps) | SQLite a day | Suited for |
|---|---|---|---|
| `10s` | 1.08 M / 3.24 M | 65 / 195 MB | chasing a problem for an hour or two |
| `30s` | 360,000 / 1.08 M | 22 / 65 MB | servers watched closely, short retention |
| `60s` (default) | 180,000 / 540,000 | 11 / 32 MB | desktops and laptops with `retention = "7d"` |
| `5m` | 36,000 / 108,000 | 2 / 6.5 MB | 30 days of history, fleets on Postgres |
| `15m` | 12,000 / 36,000 | 0.7 / 2 MB | trends only |
| `1h` | 3,000 / 9,000 | 0.2 / 0.5 MB | daily patterns only |

`top_hosts` has the largest effect (12 series per host); `hosts = false` leaves about 21 series.
Metrics go to every sink that takes `metric` events (`events = []` takes everything), so with kperf
on, keep them in a sink of their own with a short retention and list the other kinds for the main
sink: `flow`, `alert`, `audit` and the record kinds of the modules you use (`url.request`,
`encdns.use`, `heartbeat.beat`). `scribed --check-config` warns about a sink that keeps metrics
forever or longer than 30 days:

```toml
[[storage.sinks]]
name = "local-history"
kind = "sqlite"
path = "/var/lib/scribe/events.db"
events = ["flow", "alert", "audit", "url.request"]
retention = "30d"

[[storage.sinks]]
name = "metrics"
kind = "sqlite"
path = "/var/lib/scribe/metrics.db"
events = ["metric"]
retention = "7d"
```

## Capture: `[sensor]`

| Option | Default | What it does |
|---|---|---|
| `interfaces` | `[]` (automatic) | The network adapters packet capture listens on, as `scribe interfaces` names them, such as `["en0"]` or `["eth0", "eth1"]`. Automatic takes every adapter that is up, connected and has a real (not self-assigned) address; Linux uses `any`. Used on macOS, on Windows with Npcap, and as the fallback elsewhere. Applies on reload. `scribe interfaces set` and the desktop app's *Settings > Capture* choose them too; that choice is kept in the data folder until you edit this line. The older `interface = "<one device>"` still works. |
| `process_lookup` | `true` | With packet capture, find the program behind each connection: from macOS with each packet, else in the system's socket table. Restart needed. |

On Linux (eBPF) and Windows (ETW) scribed knows the program directly and these options rarely matter.

## The service: `[daemon]`

| Option | Default | What it does |
|---|---|---|
| `max_hibernate` | `4h` | The longest pause `scribe daemon hibernate` may take. scribed always wakes up on its own. |
| `user` | `""` | Linux and macOS: after opening the capture and databases, run on as this user instead of root. |
| `machine` | `""` (the host name) | This computer's name in records sent elsewhere: each history row and each webhook. Set it when host names repeat (several `MacBook-Pro`). Restart needed. |

## Who may use scribed: `[api]`

| Option | Default | What it does |
|---|---|---|
| `socket` | `""` (system default) | Where the `scribe` command finds scribed. |
| `admin_group` | `scribe-admin` | Members may change things (mode, known hosts, pause). Root and Administrators always may. Members of `scribe` may after an administrator's password (polkit, Authorization Services; [api.md](api.md#who-may-call-what)). |

Members of the `scribe` group may read (status, hosts, alerts, export). Everyone else can't reach
scribed at all. Every change is logged, refused ones too.

## Where alerts go: `[alerts]`

Every alert is always stored and shown by `scribe alerts --watch` and the `scribe notify` desktop
notifications. On top of that:

| Option | Default | What it does |
|---|---|---|
| `log` | `true` | Write a line per alert to scribed's log. |
| `max_per_minute` | `30` | At most this many per output per minute; the rest are counted. `0` = no limit. |

`[[alerts.webhooks]]` sends each alert as JSON to a web address (https only), signed so the receiver
can check it came from scribed. Set `name`, `url` and `secret` (a key kept in the system's secret
store or a root-only file). `pin_sha256` accepts only one exact server certificate.

## Storage: `[storage]`

scribed keeps two kinds of data:

- **state**: what it has learned (known hosts, alerts). `[storage.state]`, SQLite file `state.db`;
  or `kind = "postgres"` with the options below, for servers that share one database (each
  computer's state stays apart, under its `machine`).
- **history**: every connection and event, in one or more **sinks**. `[[storage.sinks]]`, by default
  SQLite file `events.db`, kept 7 days.

| Section | What it controls |
|---|---|
| `[storage.cache]` | How many hosts are kept in memory for speed (`max_hosts`, `max_memory`). |
| `[storage.buffer]` | How many writes wait in memory while the state database is away. |
| `[storage.spool]` | How much history waits on disk while a sink is away (`max_size`), and the free disk to leave (`min_free_disk`). |
| `[storage.retention]` | How long history stays and how large it may get (below). |
| `[storage.hours]` | How long hourly counts per host are kept (`keep`, `90d`). |

Each sink has a `name`, a `kind` (`sqlite` or `postgres`), which `events` it takes (`[]` = all),
`retention` (instead of `[storage.retention] default`), and how it batches writes.

### How long history stays: `[storage.retention]`

| Option | New installs | Without the table | What it does |
|---|---|---|---|
| `default` | `7d` | `30d` | How long connections, module records and metrics stay. |
| `alerts` | `90d` | `90d` | Alerts stay at least this long (longer if `default` is longer). |
| `audit` | `1y` | `1y` | The same for the audit log. |
| `max_size` | `500MiB` | `""` (no limit) | When a SQLite sink's data takes more, the oldest connections go until it takes a tenth less than this. At least `10MiB`. |

Times are `12h`, `7d`, `1y` or `forever`. scribed deletes what is over its time every hour, and gives the
space back to the disk. Totals per host and program, hourly counts and the baseline are not history: they
stay. Changes apply on reload.

A database made by an older scribed is rewritten once so that it can shrink; one over 512 MiB only with
`sudo scribe storage prune --compact`, since that takes a while and needs as much free disk again.

### Keeping some of it longer: `[[storage.keep]]`

```toml
[[storage.keep]]
type = "ssh"
for = "1y"

[[storage.keep]]
program = "/usr/bin/curl"
port = 8443
for = "forever"
```

| Option | Picks |
|---|---|
| `program` | A program: its whole path, or only its file name |
| `host` | A host and everything below it |
| `port` | The port connected to |
| `address` | An address or a range such as `192.0.2.0/24` |
| `type` | A connection type, as `scribe hosts --type` names it. Only connections recorded since scribe labels types have one |
| `alerted = true` | Hosts an alert was raised for |
| `new = true` | Hosts not on the baseline of the active profile |
| `for` | How long they stay |

Everything given in one rule must match; one matching rule is enough. A rule only ever keeps longer.
`max_size` doesn't delete what a rule holds; scribed warns in its log when that alone takes more than
the limit. Rules can also be added without editing the file, with `sudo scribe storage keep add --type ssh
--for 1y`, or in the desktop app (*Settings > History*, *Keep history* on a host or program); scribed keeps
those in its state database.

### Deleting history now

`scribe storage status` shows the size, the records and the rules. `sudo scribe storage prune
--older-than 3d` shows what would go and asks; add `--program`, `--host`, `--port`, `--address`, `--type`,
`--alerted` or `--new` to choose, `--max-size 200MiB` to shrink to a size, `--dry-run` to only look.
Alerts and the audit log are never deleted this way.

A **Postgres sink** sends history from many computers to one central database. It always uses an
encrypted, checked connection to another machine. The password never goes in the config file:
`credentials` names a secret in the system's store, saved with `scribed --set-secret`.

| Postgres option | Default | What it does |
|---|---|---|
| `url` | (required) | `postgres://user@host:5432/database`, without the password. |
| `credentials` | none | The password, as a secret: `keychain:scribe/postgres` (macOS), `secret-service:scribe-postgres` (Linux), `dpapi:C:\…\postgres.dpapi` (Windows) or `file:/etc/scribe/postgres.pass`. |
| `sslmode` | `""` | `verify-full`: the server's certificate must come from a trusted CA and name the host in `url`. `verify-ca`: from the CA in `ca`, any name. `require`, `prefer`, `disable`: on this machine only (another machine always gets `verify-full` or `verify-ca`). `""` means `verify-full` for another machine and no encryption on this one. |
| `ca` | none | A PEM file of CA certificates to trust instead of the system's, for a database with its own CA. |
| `client_cert`, `client_key` | none | A TLS client certificate (PEM file) and its private key (a secret, like `credentials`), for databases that check who connects. |

## Logs: `[log]`

| Option | Default | What it does |
|---|---|---|
| `level` | `info` | How much to write: `error`, `warn`, `info`, `debug`, `trace`. `SCRIBE_LOG` overrides it. |
| `format` | `text` | `text` for people, `json` for log tools. |
| `output` | `file` | `file`, `system` (journald, macOS log, Windows Event Viewer) or `both`. |
| `file` | system default | The log file. `""` writes to the terminal. |
| `rotate` | `daily` | Start a new file each day (`daily`) or at a size (`size`, with `max_size`). |
| `keep` | `14` | Old log files to keep. |
