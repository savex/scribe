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

### Next

1. ~~Host-update batching~~ done (above).
2. ~~Profile~~ done (above); what is left is mostly SQLite doing the writes the data model asks for.
3. ~~Decide NFR-2~~ decided 2026-12-14: "< 2 % of one core at 50 new connections/s" (was at
   1,000/s). With every flow stored in SQLite it is about 120 µs of CPU per connection, everything
   included. `--check` tests CPU only at rates up to 50/s; at 1,000/s it is reported, not checked.
4. Linux run (build container and the Ubuntu runner), then the 24 h soak (NFR-5) with `--duration 24h`.
