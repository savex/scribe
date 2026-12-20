# Load test reports

Raw outputs from `scribe-load` runs, profiles and soak data. The method, targets and the summary
of results are in [workfiles/load-test.md](../load-test.md); this folder keeps the files
behind them. Databases and the `scribe-load` binary are not kept (hundreds of MiB; `*.db` is ignored).

## 2026-12-14-load-runs

Short runs on macOS (arm64) and in the Linux build container, before and after the wake-up fixes
(commit `8b009d9`).

| File | What |
|---|---|
| `1000-per-s-20s.txt`, `1000-per-s-60s.json` / `.err` | First 1,000/s runs: 24–33 % of one core, NFR-2 missed |
| `1000-per-s-40s-before.txt`, `-after.txt` | 1,000/s with the macOS `sample` profiles below (15.6 % → 8.9 %) |
| `50-per-s-40s.txt` | 50/s after the fixes: 1.4 % of one core, nothing lost |
| `profiles/macos-sample-*.txt` | `sample scribe-load` call graphs (1 ms) |
| `profiles/linux-perf-50-per-s.txt` | `perf record` by thread and symbol in the Linux container |
| `tools/prof.py`, `tools/breakdown.py` | Summarise a `sample` call graph: busy time per thread, self time per function |

## 2026-12-15-soak-50

24 h soak at 50/s on macOS (NFR-5), started 2026-12-15T00:15Z with
`scribe-load --rate 50 --duration 24h --check`; `run.sh` started it and `sample.sh` sampled it
every 5 minutes into `samples.csv` (RSS KiB, open files, data KiB, spool files). The soak now runs
through `scripts/soak.sh`; `samples.csv` here is a copy and is refreshed until the run ends.

`analysis/` is the mid-run analysis at 3.4 h (`samples-at-0341Z.csv`):

- Open files flat at 23, spool always empty.
- Memory 18.9 → 53.5 MiB and still rising: the median of the last quarter is 35 % above the
  second quarter (NFR-5 allows 10 %).
- The host cache stops at 50,000 hosts (reached after 1.25 h), so it is not the cause. The policy's
  `raised` map (`crates/policy/src/engine.rs`, dedupe key host + process) is never pruned and grows
  with every new alert key (32,283 at 3.4 h; the load sends 20 % of TLS to new hosts). The four
  largest memory steps fall exactly where the key count passes a hash-map resize point
  (3,584, 7,168, 14,336, 28,672); the host count matches none of them. Correlation at first; the heap profile in `2026-12-15-dedupe-fix` confirms it.
- `memory.html`: memory over time with the resize points, and memory against alert keys
  (Chart.js from a CDN). `series.json`: samples joined with hosts, alert keys and flows.
- `analyse.py <folder> [samples.csv]` recomputes it; the folder needs `db/state.db` and
  `db/events.db` copied from the soak's data folder (`python3 -I analyse.py …`).

`analysis-14h/` is the same analysis at 14.2 h (`samples-at-1426Z.csv`, 171 samples), plus two heap
snapshots of the running soak 30 min apart (`heap/`, 14:28 and 14:58 UTC):

- Open files still 23, spool still empty. Memory 75.6 MiB; last quarter 20 % above the second
  (NFR-5 still failing, but the rise slowed: +22.7 MiB in the first 2 h, about +3 MiB per 2 h after 6 h).
- New alert keys fell from 23,392 in the first 2 h to 706 in the last span, so the dedupe map's growth
  slows by itself; at 14 h it still holds about 34 MiB of the 57 MiB live heap (38,925 blocks of
  640 B plus the 10.8 MB table).
- Live heap grew 0.2 MiB in 30 min (119 more 640 B blocks, the new keys). The rest of the creep is
  not live data: free space in the small-allocation zone grew (fragmentation 14.8 → 16.0 MB).
- One 6 MiB block is `scribe-load`'s own list of RSS samples (24 B every 250 ms; 262,144 entries =
  6,144 KiB); it doubles to 12 MiB at about 18.2 h, a measurement artifact counted as memory growth.
  Fixed after this run: `scribe-load` now allocates its samples in full at the start.
- After the snapshots the sampled RSS fell from 77 to 66 MiB (the system compressed pages while
  `heap` paused the process), so the samples after 14:28 are not comparable with earlier ones.

## 2026-12-15-dedupe-fix

The soak's memory finding, checked and fixed. `run.sh` runs one build at 1,000/s for 35 min
(`--duration` in the file) and samples RSS every 30 s into `rss.csv`; `old/` is the soak's build,
`new/` prunes the policy's ended dedupe windows every half window. Both stored 2.1 M flows,
455,859 hosts and 95,513 alerts with nothing lost.

| Minute | 3 | 9 | 15 | 21 | 27 | 33 |
|---|---|---|---|---|---|---|
| old, MiB | 43.4 | 56.1 | 63.4 | 75.4 | 86.6 | 92.2 |
| new, MiB | 43.9 | 56.6 | 62.4 | 65.1 | 68.1 | 63.5 |

Old peaked at 96.3 MiB (NFR-3 missed); new at 68.2 MiB, level once pruning starts (the first keys
leave about 15 min in). `heap/` holds `heap -s` and `vmmap -summary` of a first fix build (pruning
once per window) at 3 and 9 min of a 10 min run, before any key had left: the growth is one hash table doubling
(5.4 → 10.8 MB, the dedupe map passing 28,672 keys) and 640-byte blocks (10,840 → 23,387, most
likely each alert's notes map).

## 2026-12-15-soak-50/profile.json

The real soak's first 14 whole hours per hour (new flows, alerts, new hosts, new alert keys, mean
resident memory), made with `scripts/soak-profile.py make` from the 14.2 h snapshot. Squeezed
soaks are checked against it with `scripts/soak.sh compare --profile …`.

## 2026-12-15-squeezed

The first time-squeezed soaks (`workfiles/load-test.md`, *Time-squeezed soak*): `result.txt`
(scribe-load's report), `samples.csv` (written by scribe-load every 5 virtual minutes) and the
comparison with the profile.

- `fixed-x24/`: the fixed build, 24 h at 50/s in 60 min (1,200/s). Traffic within 1 % of the
  profile every hour; resident memory 30.9 → 30.9 MiB and live heap 8.9 → 8.7 MiB (second against
  last quarter); NFR-5 holds.
- `old-policy-x14/`: the policy before `f21209a`, 14 h in 60 min (700/s), as calibration. Traffic
  within 1 %; memory within 15 % of the real soak for 8 hours, then higher (+24 % at hour 12);
  live heap 38.3 → 43.9 MiB. Fails NFR-5, like the real soak.

## 2026-12-19-soak-linux

The real-time 24 h soak that met NFR-5: `scripts/soak.sh start` (50/s for 24 h) on the Linux PC
(Ubuntu 24.04.5, kernel 6.8, i9-14900KF, NVMe), 2026-12-19T01:15Z to 2026-12-20T01:15Z, a build
of main from 2026-12-19 (with the dedupe fix `f21209a` and fixed-size `scribe-load` samples).

| File | What |
|---|---|
| `samples.csv` | 289 rows, every 5 min: real time, hours, resident memory, live heap and its peak (KiB), open files, data size, spool files |
| `result.txt` | `scribe-load`'s report at the end (rate, flows by kind, stored, CPU, memory, heap, lag, disk) |
| `status.txt` | `soak.sh status` after the end, with the NFR-5 verdict |

