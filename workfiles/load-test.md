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
TLS to never-seen hosts), `--mode`, `--data-dir` (keep the databases), `--seed`. A short version
runs in the fast test run as INT-21.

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
- **Lag to the database:** every 250 ms, the age of the newest flow row in `events.db` (read-only
  connection, new rows only). Upper bound of event-to-database latency for that moment.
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

### Next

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
   [loadtests/](../loadtests/README.md). Fixed: ended windows are now dropped (every half
   window), so the map holds at most the last 1.5 windows of alert keys. At 1,000/s for 35 min the
   old build reached 92 MiB and still rose, the fixed one levelled at 62–68 MiB
   (`loadtests/2026-12-15-dedupe-fix`). At 14 h the rise had slowed to about 1.5–2 MiB/h, partly
   `scribe-load`'s own sample lists (6 MiB, doubling at 18 h); they are now fixed-size (lags in a
   1 ms histogram, at most 4,096 memory samples). The soak needs a rerun with both fixes.
