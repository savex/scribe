#!/usr/bin/env bash
# Soak test (NFR-5: 24 h with flat memory, no handle leaks, empty spool) with scribe-load.
#
#   scripts/soak.sh start [--rate 50] [--duration 24h] [--dir target/soak]
#   scripts/soak.sh status [--dir target/soak]
#
# start   builds scribe-load (release), copies it into the folder (so a rebuild can't disturb the run),
#         runs it detached under `caffeinate -i` on macOS (idle sleep would pause it; closing the lid
#         still does), and samples it every 5 minutes into samples.csv: resident memory, open files,
#         data size, spool files. The report and exit code go to result.txt when it ends.
# status  shows whether it runs, elapsed and remaining time, the first, lowest, highest and latest
#         samples, and the NFR-5 verdict so far; after the end, the tool's report.
#
# Linux and macOS. The folder is replaced by `start`; keep a finished run elsewhere first.
set -euo pipefail
cd "$(dirname "$0")/.."

cmd=${1:-status}
shift || true
rate=50
duration=24h
dir=target/soak
while [[ $# -gt 0 ]]; do
  case $1 in
    --rate) rate=$2; shift 2 ;;
    --duration) duration=$2; shift 2 ;;
    --dir) dir=$2; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "soak.sh: unknown option $1" >&2; exit 2 ;;
  esac
done
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)

sampler() {
  # Runs detached (`_sample`): samples the pid in $dir/pid every 5 minutes until it exits.
  local pid
  pid=$(cat "$dir/pid")
  while kill -0 "$pid" 2>/dev/null; do
    local rss fds dsz spool
    rss=$(ps -o rss= -p "$pid" | tr -d ' ')
    fds=$(lsof -p "$pid" 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')
    dsz=$(du -sk "$dir/data" | cut -f1)
    spool=$(find "$dir/data" -path '*spool*' -type f 2>/dev/null | wc -l | tr -d ' ')
    echo "$(date -u +%FT%TZ),$rss,$fds,$dsz,$spool" >>"$dir/samples.csv"
    sleep 300
  done
}

start() {
  if [[ -f $dir/pid ]] && kill -0 "$(cat "$dir/pid")" 2>/dev/null; then
    echo "soak.sh: a soak is already running in $dir (pid $(cat "$dir/pid"))" >&2
    exit 1
  fi
  cargo build --release -q -p scribe-tests --bin scribe-load
  rm -rf "$dir/data" "$dir/result.txt" "$dir/samples.csv" "$dir/pid"
  mkdir -p "$dir/data"
  cp target/release/scribe-load "$dir/scribe-load"
  # A wrapper shell runs the tool and appends its exit code to the report.
  RESULT=$dir/result.txt nohup bash -c '"$@"; echo "exit $?" >>"$RESULT"' soak "$dir/scribe-load" --rate "$rate" \
    --duration "$duration" --data-dir "$dir/data" --check >"$dir/result.txt" 2>&1 &
  local wrapper=$! pid=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    pid=$(pgrep -P "$wrapper" || true)
    [[ -n $pid ]] && break
    sleep 0.5
  done
  if [[ -z $pid ]]; then
    echo "soak.sh: scribe-load did not start; see $dir/result.txt" >&2
    exit 1
  fi
  echo "$pid" >"$dir/pid"
  # macOS: no idle sleep while it runs (closing the lid still sleeps).
  if [[ $(uname) == Darwin ]]; then
    nohup caffeinate -i -w "$pid" >/dev/null 2>&1 &
  fi
  echo "time_utc,rss_kib,open_files,data_kib,spool_files" >"$dir/samples.csv"
  nohup "$0" _sample --dir "$dir" >/dev/null 2>&1 &
  echo "soak started: $rate new connections/s for $duration, pid $pid, folder $dir"
  echo "check it with: scripts/soak.sh status --dir $dir"
}

status() {
  if [[ ! -f $dir/samples.csv ]]; then
    echo "no soak in $dir (start one with scripts/soak.sh start)"
    exit 1
  fi
  local pid=""
  [[ -f $dir/pid ]] && pid=$(cat "$dir/pid")
  if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null; then
    local args etime
    args=$(ps -o command= -p "$pid")
    etime=$(ps -o etime= -p "$pid" | tr -d ' ')
    echo "running   pid $pid, for $etime (${args#*scribe-load })"
    python3 - "$etime" "$args" <<'PY'
import re, sys
def secs(etime):  # [[dd-]hh:]mm:ss
    days, _, rest = etime.rpartition("-")
    parts = [int(p) for p in rest.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    h, m, s = parts
    return (int(days) if days else 0) * 86400 + h * 3600 + m * 60 + s
m = re.search(r"--duration (\d+)([smhd])", sys.argv[2])
if m:
    total = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    left = max(total - secs(sys.argv[1]), 0)
    when = f"{left // 3600} h {left % 3600 // 60} min" if left >= 3600 else f"{left // 60} min {left % 60} s"
    print(f"remaining {when} ({100 * (total - left) / total:.0f} % done)")
PY
  else
    echo "finished"
  fi
  python3 - "$dir/samples.csv" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1])))
if not rows:
    print("samples   none yet (the first comes a few seconds after the start)")
    sys.exit()
mib = lambda r: int(r["rss_kib"]) / 1024
first, last = rows[0], rows[-1]
low, high = min(rows, key=mib), max(rows, key=mib)
print(f"samples   {len(rows)}, every 5 min; latest {last['time_utc']}")
print(f"memory    first {mib(first):.1f} MiB, lowest {mib(low):.1f}, highest {mib(high):.1f}, latest {mib(last):.1f}")
fds = [int(r["open_files"]) for r in rows]
print(f"files     first {fds[0]}, highest {max(fds)}, latest {fds[-1]}")
print(f"data      {int(last['data_kib']) / 1024:.0f} MiB; spool files now {last['spool_files']}, most {max(int(r['spool_files']) for r in rows)}")
# NFR-5 so far: memory flat (last quarter's median within 10 % of the second quarter's, after the
# host cache has filled), open files not growing, spool empty at the latest sample.
problems = []
if len(rows) >= 8:
    q = len(rows) // 4
    med = lambda xs: sorted(xs)[len(xs) // 2]
    early, late = med([mib(r) for r in rows[q:2 * q]]), med([mib(r) for r in rows[-q:]])
    if late > early * 1.10:
        problems.append(f"memory grows: {early:.1f} -> {late:.1f} MiB (median, 2nd vs last quarter)")
    if max(fds[-q:]) > max(fds[q:2 * q]) + 5:
        problems.append(f"open files grow: {max(fds[q:2 * q])} -> {max(fds[-q:])}")
else:
    problems.append("too early to judge (needs 8 samples, 40 min)")
if last["spool_files"] != "0":
    problems.append(f"{last['spool_files']} spool files at the latest sample")
print("NFR-5     " + ("on track" if not problems else "; ".join(problems)))
PY
  if [[ -s $dir/result.txt ]]; then
    echo "--- report"
    cat "$dir/result.txt"
  fi
}

case $cmd in
  start) start ;;
  status) status ;;
  _sample) sampler ;;
  *) echo "usage: scripts/soak.sh start|status [--rate N] [--duration D] [--dir DIR]" >&2; exit 2 ;;
esac
