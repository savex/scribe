# Load test reports

Raw outputs from `scribe-load` runs, profiles and soak data. The method, targets and the summary
of results are in [workfiles/load-test.md](../workfiles/load-test.md); this folder keeps the files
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
  (3,584, 7,168, 14,336, 28,672); the host count matches none of them. Correlation, not a heap profile.
- `memory.html`: memory over time with the resize points, and memory against alert keys
  (Chart.js from a CDN). `series.json`: samples joined with hosts, alert keys and flows.
- `analyse.py <folder> [samples.csv]` recomputes it; the folder needs `db/state.db` and
  `db/events.db` copied from the soak's data folder (`python3 -I analyse.py …`).
