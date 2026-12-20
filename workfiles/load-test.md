# Load test (plan phase 14, NFR-1 – NFR-4)

**Tool:** `scribe-load` (`tests/load/main.rs`, engine in `tests/support/load.rs`). It runs scribed's
real pipeline in-process (`serve_with`: enrichment, QUIC holding, the `url` and `encdns` modules,
policy, storage manager, SQLite state store and events sink, audit chain) and feeds it from a paced
sensor instead of a capture:

```bash
cargo run --release -p scribe-tests --bin scribe-load -- --rate 1000 --duration 60s
cargo run --release -p scribe-tests --bin scribe-load -- --json --check   # exit 1 on a missed target
```

Options: `--rate` (new connections/s), `--duration`, `--hosts` (known names), `--fresh` (share of
TLS to never-seen hosts), `--mode`, `--data-dir` (keep the databases), `--seed`; `--kperf <sections>`
(kperf beside the load, those sections logged and every other one off, `default` for kperf's own
defaults; `--kperf-interval`, default 10 s; the report adds kperf's metric rows; a section's cost is
the CPU difference against a run without it, kperf spec 12.5). A short version runs in the fast test
run as INT-21 (INT-21b with kperf).

## Traffic

Generated, never captured: `2001:db8::/32` and `198.51.100.0/24`, `s<n>.example.com` (known,
popular ones picked more often: index = n · u²) and `n<seq>.example.net` (never seen before).
Per second at `--rate 1000`:

| Kind | Share of new connections | What the pipeline does |
|---|---|---|
| TLS with a ClientHello (SNI) | 72 % (a fifth of them to new hosts) | SNI parse, host upsert, policy |
| QUIC v1 Initial (ALPN h3) | 15 % | Initial decryption (ring), SNI |
| Plaintext HTTP GET | 8 % | `Host`, URL module note and record |
| Raw IP (no name, port 8443) | 3 % | `raw_ip` / `unusual_port` scoring |
| DoT (TLS to port 853) | 2 % | `encdns` note, record, signal |
| DNS answers (AAAA) | +20 % of the rate | DNS cache |
| Closes | about half of the TLS connections | bytes added to host counters |

40 processes (`/usr/bin/app<n>`), sensor with process info.

## Measurements

- **CPU:** process user + system time (`getrusage`) minus the generator's and the measuring thread's
  own CPU (`CLOCK_THREAD_CPUTIME_ID`), divided by the run length. Includes start-up and the final
  drain. Not measured on Windows yet.
- **Memory:** peak resident size (`ru_maxrss`) of the whole process, so it includes the generator's
  prepared packets (1.4 MiB) and the test harness; resident size sampled every 250 ms (Linux
  `/proc/self/statm`, macOS `proc_pidinfo`), median of the first and the last quarter.
- **Live heap:** `scribe-load` installs a counting global allocator (`CountingAlloc`: two relaxed
  atomics per allocation) and reports the bytes allocated and not freed: peak and quarter medians.
  It counts Rust allocations only; the bundled SQLite allocates through the system allocator
  directly, so live heap stays well under resident size (9 MiB against 29 MiB at 1,000/s).
- **Lag to the database:** every 250 ms, the age of the newest flow row in `events.db` (read-only
  connection, new rows only). Upper bound of event-to-database latency for that moment. In a
  squeezed run stored times are virtual; the lag is divided back to real time.
- **Lost flows:** new-flow rows in `events.db` against new flows sent. Closes are not stored as rows
  by design (they only add bytes to the host counters).

## Results

### 2026-12-14 — macOS 26, Apple M2 Max (12 cores), release build, commit after `dc3c9c3`

`--rate 1000 --duration 60s`, caution mode, defaults otherwise:

| Measure | Result | Target | |
|---|---|---|---|
| New connections/s reached | 1,000 (0 late ticks) | 1,000 (NFR-1) | ✅ |
| New flows lost | 0 of 60,000 | 0 | ✅ |
| CPU | **33.3 % of one core** | < 2 % (NFR-2 as it read then; now at 50/s) | ❌ |
| Peak memory | 30.7 MiB (24.6 → 30.2 MiB first → last quarter) | < 100 MB (NFR-3) | ✅ |
| Lag to the database | p50 139 ms, p99 262 ms, max 263 ms; drain 1.0 s | p99 < 1 s (NFR-4) | ✅ |
| Stored | 14,914 hosts, 5,800 alerts | — | |
| Disk | events.db 30.6 MiB, state.db 9.6 MiB (≈ 0.5 KiB per new flow) | — | |

Shorter runs: learn mode 30.9 %, caution 32.2 %, caution without new hosts 31.5 % (15 s each), so
alerts and new hosts hardly matter; the cost is per connection.

**Where the CPU goes** (macOS `sample`, 8 s, running samples only): of scribed's own time almost all
is SQLite in the **state store**: `pipeline::store` calls `upsert_host` once per host delta, so
every connection is its own state-store transaction (~1,000 commits/s). The events sink, which
batches (`batch_max_events = 500`), costs a small fraction. Enrichment, QUIC decryption, the
modules and the policy hardly show. Experiment (not committed): skipping the host upserts brings
the run to **15.7 %**. The rest is not profiled yet.

Smaller findings:

- `Chain::seal` rewrites and renames `audit.chain` for every observation that produced an alert
  (here ~100 a second; in real use alerts are rare). Saving at most once per write batch would do.
- Memory grows slowly over the minute (+5.6 MiB), consistent with the host cache filling (14,914
  hosts, default 32 MiB budget); a soak run (NFR-5) should show it level off.

### 2026-12-14 — after host-update batching

Same machine, traffic and seed. The state store now gets host updates merged and in one
transaction per batch (`BatchedState` in `scribe-storage-manager`, specs 10.5 *Host-update
batching*).

| Measure | Before | After |
|---|---|---|
| CPU | 33.3 % of one core | **18.9 %** |
| New flows lost | 0 | 0 |
| Peak memory | 30.7 MiB | 30.3 MiB |
| Lag p99 | 262 ms | 272 ms |
| Stored hosts | 14,914 | 14,914 |

What a crash can lose now: up to 1 s of host counters (already the case for flow events in the
sinks' batches). Readers (`scribe hosts`, `--hourly`, process lists) flush first and see every
update.

### 2026-12-14 — after profiling

Profiled with macOS `sample` on a release build with line tables
(`CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`), 25 s inside a 40 s run. Of scribe's busy time:

| Cost | Share | Fix |
|---|---|---|
| SQLite parsing and planning the three host statements for every delta (`execute` with SQL text) | ~25 % | `prepare_cached` for the host, hour, process, alert-state and module-state writes |
| `Chain::seal` creating, writing and renaming `audit.chain` for every batch with an alert (~100/s here) | ~20 % | Two fixed slots written in place (one `pwrite`), each with a keyed check; a torn slot falls back to the other |
| SQLite page writes, commits and WAL checkpoints for ~3,000 indexed row writes/s | ~30 % | none: the counters themselves |
| Events sink (one row per flow) | ~10 % | none |

Repeated 60 s runs at 1,000 new flows/s, same seed:

| Build | CPU |
|---|---|
| Before (after host-update batching) | 19.0 %, 19.7 % |
| After | 11.7 %, 13.0 %, 13.8 % |

At lower rates (after): **50 new flows/s 1.4 %** (meets NFR-2 as restated below), 200 new flows/s 3.4 %. Memory and
lag unchanged (peak 30.5 MiB, p99 262 ms at 1,000/s).

### 2026-12-14 — Linux, build container (kernel 6.18, arm64 VM under Apple's `container`, 9 CPUs)

Same commit as the profiling runs (`e7b05f6`), release build inside the container
(`scripts/build/linux.sh run`), same traffic and seed:

| New connections/s | CPU | Peak memory | Lag p99 | Lost |
|---|---|---|---|---|
| 5 | 0.4 % | 15.0 MiB | — | 0 |
| 20 | 1.1 % | 16.0 MiB | — | 0 |
| 50 (60 s, three runs) | **2.0 %, 2.1 %, 2.2 %** | 17.4 MiB | 254 ms | 0 |
| 50 (300 s) | 2.1 % | 20.6 MiB | 253 ms | 0 |
| 200 | 4.8 % | 20.7 MiB | 254 ms | 0 |
| 1,000 (two runs) | 15.6 %, 16.1 % | 26.3 MiB | 264 – 267 ms | 0 |

NFR-1, 3 and 4 hold; **NFR-2 misses narrowly** (2.0 – 2.2 % against < 2 %; `--check` exits 1).
What it is not:

- Not a fixed cost: 0.4 % at 5/s.
- Not the disk: 2.0 % with the databases on `tmpfs` (`--data-dir /dev/shm/…`).
- Not new hosts: 2.1 % over 300 s, 2.0 % with 200 known hosts and no new ones (`--hosts 200 --fresh 0`).

Per connection, 50/s costs about 400 µs here and 280 µs on the M2 Max, against 155 µs and 130 µs
at 1,000/s: the once-a-second work (one events-sink commit, one host batch, the alert and module
state writes) and the hand-offs between threads are spread over fewer connections. A macOS `sample`
at 50/s finds no single hot spot; scribed's busy time splits into the pipeline thread 32 %, the
state store 24 % (mostly the commit of the per-second host batch), the tokio workers 19 %, the
sensor forwarding thread 17 % and the events sink 9 %. The VM makes all of it about 1.2× (1,000/s)
to 1.5× (50/s) slower than the M2 Max.

Not done: a profile on Linux (no `perf` in the build image). The number that counts is from real
Linux hardware or the Ubuntu runner, which needs an approved workflow run.

### 2026-12-14 — fewer thread wake-ups (Linux and macOS)

`perf` in the Ubuntu build container (`linux-tools` 6.8, 25 s at 50/s, `cpu-clock`, DWARF call
graphs) put the kernel's wake-up paths at the top: `try_to_wake_up`, `futex_wake` and
`eventfd_write` in the sensor forwarding thread, the tokio workers and the pipeline. Each
observation crossed sensor thread → `scribe-sensor-forward` → async loop, and every published
event woke each sink's writer task; in a VM each wake-up is a trip out to the host. SQLite, the
policy and enrichment were each under 1 %. Two changes:

1. **No forwarding thread.** `Sensor::start` takes an `ObservationSender` (`scribe-core`); scribed's
   sends straight into the async loop's queue (unbounded, like the std channel it replaces). Tests
   and the conformance suite pass a std `Sender` with `.into()`.
2. **Writers woken per batch window.** `publish` adds to a per-sink inbox and wakes the writer only
   to open a batch window or when a full batch waits: about once per `batch_max_wait` at low rates
   instead of once per event. A writer that falls behind still makes `publish` drop and count
   (1,024 calls waiting).

| Run (60 s) | Linux container before | after | macOS before | after |
|---|---|---|---|---|
| 50/s | 2.0 – 2.2 % | **1.4 %, 1.4 %, 1.4 %** | 1.4 % | 1.5 %, 1.5 % |
| 200/s | 4.8 % | 3.7 % | 3.4 % | — |
| 1,000/s | 15.6 %, 16.1 % | 14.1 % | 11.7 – 13.8 % | 13.4 % |

Nothing lost, lag p99 251 – 269 ms, `--check` at 50/s passes on Linux. macOS hardly changes:
wake-ups are cheap there; the VM paid for them.

### 2026-12-17 — kperf beside the load (macOS 27.2.1, Apple M2 Max, release build)

`scribe-load --rate 50 --duration 60s`, kperf at its 10 s floor (the costliest interval), run as a
user (no root helper, no probes: macOS has none for `syscalls`, `fs`, `tracepoints`):

| Run | CPU (% of one core) | Peak memory | kperf rows |
|---|---|---|---|
| without kperf (three runs) | 0.96, 1.30, 1.41 | 21.2–21.4 MiB | — |
| `--kperf default` (`net` logged, summary of the demand sections) | 1.49 | 22.7 MiB | 210 |
| `--kperf net,sched,cpu,mem,disk` | 1.48 | 22.7 MiB | 280 |

kperf's OS-table sections cost at most ~0.2 points, inside the run-to-run spread (0.96–1.41);
NFR-2 (< 2 % at 50/s) holds with every section macOS can log. The Linux probe sections (`syscalls`,
`fs`, `disk` probes) need a run as root on Linux, where the probes load.

### 2026-12-18 — kperf beside the load, as root (Linux, Intel i9-14900KF, bare metal, release build)

Ubuntu, kernel 6.8.0-137, 32 CPUs; `sudo scribe-load --rate 50 --duration 60s`, kperf at its 10 s
floor; as root, so the eBPF probes of `sched`, `disk`, `fs`, `syscalls` and `tracepoints` load:

| Run | CPU (% of one core) | Peak memory | kperf rows |
|---|---|---|---|
| without kperf (three runs) | 1.2, 1.4, 1.4 | 18.1–18.5 MiB | — |
| `--kperf default` | 1.5 | 29.3 MiB | 180 |
| `--kperf net,sched,cpu,mem,disk,fs,syscalls,tracepoints` | 1.8 | 32.7 MiB | 730 |

3,000 flows stored, nothing lost in every run. Every section costs about 0.4 points at 50/s; NFR-2
(< 2 %) holds with all of them on. The probes' own time in the kernel runs in the traced programs'
context and isn't counted in scribed's CPU. This is also the run on real Linux hardware that item 4
below asked for: 1.2–1.4 % without kperf, as in the build container.


1. ~~Host-update batching~~ done (above).
2. ~~Profile~~ done (above); what is left is mostly SQLite doing the writes the data model asks for.
3. ~~Decide NFR-2~~ decided 2026-12-14: "< 2 % of one core at 50 new connections/s" (was at
   1,000/s). With every flow stored in SQLite it is about 120 µs of CPU per connection, everything
   included. `--check` tests CPU only at rates up to 50/s; at 1,000/s it is reported, not checked.
4. ~~Linux run in the build container~~ done (above), and after fewer wake-ups NFR-2 holds there
   (1.4 %). Still worth one run on real Linux hardware or the Ubuntu runner (x86_64). A longer
   host-batch window at low rates (2 s) remains in reserve.
5. The 24 h soak (NFR-5): `scripts/soak.sh start` (50/s for 24 h in `target/soak`, sampled every
   5 min: memory, open files, data size, spool files) and `scripts/soak.sh status` (elapsed and
   remaining time, first / lowest / highest / latest samples, NFR-5 so far, the report at the end).
   First run started 2026-12-15 00:15 UTC on macOS.
   At 3.4 h open files stay at 23 and the spool empty, but memory rose 18.9 → 53.5 MiB (+35 % second
   to last quarter): the policy's `raised` dedupe map is never pruned and grows with every new alert
   key; its resize points match the memory steps. Raw files and the analysis are in
   [loadtests/](loadtests/README.md). Fixed: ended windows are now dropped (every half
   window), so the map holds at most the last 1.5 windows of alert keys. At 1,000/s for 35 min the
   old build reached 92 MiB and still rose, the fixed one levelled at 62–68 MiB
   (`workfiles/loadtests/2026-12-15-dedupe-fix`). At 14 h the rise had slowed to about 1.5–2 MiB/h, partly
   `scribe-load`'s own sample lists (6 MiB, doubling at 18 h); they are now fixed-size (lags in a
   1 ms histogram, at most 4,096 memory samples). The soak needs a rerun with both fixes.
   **Rerun done, NFR-5 met (2026-12-19/20, real time on the Linux PC,**
   [loadtests/2026-12-19-soak-linux](loadtests/README.md)**):** 50 new flows/s for 24 h (0 late
   ticks), 4,320,000 flows stored and none lost (934,451 hosts, 425,801 alerts), 1.6 % of one core
   (NFR-2), lag to the database p50 132 ms / p99 254 ms / max 434 ms. Resident memory, median of
   the second against the last quarter: 29.05 → 30.52 MiB (+5.1 %, within 10 %); live Rust heap
   8.20 → 8.28 MiB (+1 %); open files 19 from hour 1 to the end; spool always empty; events.db
   1.8 GiB, state.db 296 MiB. Resident memory doesn't creep but steps: from 17 MiB at the start to
   27 MiB in the first hour, then +2.6 MiB at about 7 h, +1.4 MiB at 14 h and +1.4 MiB at 23 h,
   flat between, while the Rust heap stays flat. The steps are outside the Rust heap (most likely
   SQLite's own allocations or the C allocator keeping freed memory as the databases grow; not
   confirmed). At that pace it would be about 4 MiB a day, well inside NFR-5 and the 100 MB
   target; a longer run, or an explicit SQLite `cache_size`, would show whether it levels off
   (optional). The report's "first quarter 26.4 → last quarter 30.5 MiB" includes the first hour's
   climb to steady state, which the NFR-5 check leaves out.
6. Time-squeezed soak (below): a 24 h soak in about an hour, checked against the real soak's
   profile hour by hour.

## Time-squeezed soak

`scripts/soak.sh start --squeeze N` (`scribe-load --time-scale N`) runs scribed on a
`ScaledClock` (`scribe-test-support`), N times faster than real time from the start, and generates
the traffic N times as often: `--rate 50 --duration 24h --squeeze 24` is 1,200 new flows/s for one
real hour. Every hour of virtual time then holds the same traffic as a real hour at 50/s.

- **What runs on the squeezed clock:** everything that reads `scribe_core::Clock`: event times,
  the dedupe window and its pruning, DNS TTLs, learn time, alert throttling, threat-list refresh,
  retention age. The daemon takes the clock from `ServeOptions::clock` (default the system clock).
- **What stays real:** timers that pace work (`tokio::time`): the batch window, how often retention
  runs, retry backoff, the 1 s ticker. They bound throughput, not the 24 h shape.
- **Samples:** `scribe-load --samples FILE` writes a row every 5 virtual minutes from inside the
  process: real time, virtual hours, resident memory, live heap, open files (`/dev/fd`,
  `/proc/self/fd`), data size, spool files. `soak.sh` no longer samples from outside (`ps`,
  `lsof`), so a squeezed run is sampled as finely as a real one; open files count descriptors only,
  so the number is lower than `lsof`'s (19 against 23).
- **Verdict:** `soak.sh status` checks resident memory and live heap (median of the second against
  the last quarter, within 10 %), open files and spool, as before.
- **Profile:** `scripts/soak-profile.py make` turns a soak's databases and samples into per-hour
  traffic and memory (`workfiles/loadtests/2026-12-15-soak-50/profile.json`, 14 h of the first real soak:
  180,000 new flows, about 39,000 new hosts and 14,754 → 323 new alert keys per hour).
  `soak.sh compare --profile FILE` checks a run's cumulative hosts, alert keys and flows per
  virtual hour within 15 %; `--memory` also compares resident memory (calibration).
- **First runs (2026-12-15, macOS, `workfiles/loadtests/2026-12-15-squeezed`):**

  | Run | Real | Traffic vs profile | Memory, 2nd → last quarter | Live heap, 2nd → last quarter | NFR-5 |
  |---|---|---|---|---|---|
  | Fixed build, `--squeeze 24` (24 h) | 60 min at 1,200/s, 15 % CPU, nothing lost | within 1 % every hour | 30.9 → 30.9 MiB, peak 33.7 | 8.9 → 8.7 MiB | holds |
  | Old policy (before `f21209a`), `--squeeze 14` | 60 min at 700/s | within 1 % every hour | 63.1 → 89.1 MiB (+41 %) | 38.3 → 43.9 MiB (+15 %) | fails, as the real soak |

  Calibration: the squeezed old-policy run reproduces the real soak's traffic hour by hour and its
  memory within 15 % for 8 hours; after that its resident memory runs higher (+18 % at hour 8,
  +24 % at hour 12) while live heap rises only about 0.5 MiB per hour. The extra is outside the
  Rust heap (most likely SQLite and allocator churn at 14× the write rate; not confirmed), so
  squeezed runs overstate resident memory: a pass is meaningful, a resident-memory failure needs
  the live-heap trend or a real-time run to confirm. `soak.sh compare --memory` keeps the 15 %
  tolerance and so reports this calibration as not matching after hour 7.
- **Limits:** CPU and latency are those of the squeezed rate (NFR-2 needs a real-time run); work
  that depends on real time rather than event count (retention runs, SQLite checkpoints) is not
  compressed; total disk and allocator churn are the same as in a real soak. Before a release
  one real-time 24 h soak still runs.
