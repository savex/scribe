#!/usr/bin/env python3
"""Soak profiles: what a soak looks like per (virtual) hour, and whether another run matches it.

  soak-profile.py make    --data DIR --samples CSV -o profile.json [--source TEXT]
  soak-profile.py compare --profile profile.json --data DIR --samples CSV [--memory]

DIR is a soak's data folder (or a copy) with events.db and state.db; CSV is its samples.csv.
Hours count from the first stored event, in the stored (virtual) time, so a time-squeezed run
(`scribe-load --time-scale`) lines up with a real-time one hour by hour.

`make` writes, per hour: new flows, alerts, new hosts, new alert keys (host + process), and the
mean resident memory (and live heap, when the samples have it).

`compare` puts a run next to a profile for the hours both have and checks the traffic: the
cumulative new hosts, alert keys and flows must stay within 15 % of the profile's. With --memory
it also checks the mean resident memory per hour within 15 % (use it to calibrate the squeezed
soak against a real one of the same build). Exit 0 when the checks pass, 1 when not, 2 on errors.
Read-only; run it with `python3 -I`.
"""
import argparse
import csv
import datetime as dt
import json
import sqlite3
import sys

TOLERANCE = 0.15


def open_ro(path):
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def parse_time(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()


def hours_of(data):
    """Per hour from the first stored event: flows, alerts, new hosts, new alert keys."""
    ev = open_ro(f"{data}/events.db")
    st = open_ro(f"{data}/state.db")
    t0 = ev.execute("SELECT min(ts) FROM events WHERE kind = 'flow'").fetchone()[0]
    if t0 is None:
        raise SystemExit("no flows stored yet")
    hour = lambda ts: int((ts - t0) // 3_600_000)
    rows = {}

    def add(h, key, n=1):
        rows.setdefault(h, {"flows": 0, "alerts": 0, "hosts": 0, "alert_keys": 0})[key] += n

    for h, n in ev.execute(
        "SELECT (ts - ?1) / 3600000, count(*) FROM events WHERE kind = 'flow' GROUP BY 1", (t0,)
    ):
        add(int(h), "flows", n)
    seen = set()
    for ts, payload in ev.execute("SELECT ts, payload FROM events WHERE kind = 'alert' ORDER BY ts"):
        h = hour(ts)
        add(h, "alerts")
        j = json.loads(payload)
        key = (j.get("host") or str(j.get("dst_ip")), j.get("process_path"))
        if key not in seen:
            seen.add(key)
            add(h, "alert_keys")
    for (first,) in st.execute("SELECT first_seen FROM hosts"):
        if first >= t0:
            add(hour(first), "hosts")
    return t0, rows


def memory_of(samples, t0_ms):
    """Mean resident memory (and live heap) per hour, MiB, from a samples.csv."""
    rows = list(csv.DictReader(open(samples)))
    if not rows:
        return {}
    out = {}
    for r in rows:
        if r.get("virtual_h"):
            h = int(float(r["virtual_h"]))
        else:  # a real-time soak's samples: hours since the first event, by the wall clock
            h = int((parse_time(r["time_utc"]) * 1000 - t0_ms) // 3_600_000)
        if h < 0 or not r.get("rss_kib"):
            continue
        m = out.setdefault(h, {"rss": [], "heap": []})
        m["rss"].append(int(r["rss_kib"]) / 1024)
        if r.get("heap_kib"):
            m["heap"].append(int(r["heap_kib"]) / 1024)
    mean = lambda xs: round(sum(xs) / len(xs), 1) if xs else None
    return {h: {"rss_mib": mean(m["rss"]), "heap_mib": mean(m["heap"])} for h, m in out.items()}


def profile(data, samples):
    t0, rows = hours_of(data)
    mem = memory_of(samples, t0)
    hours = []
    # The last hour is usually partial; keep only whole ones.
    for h in range(max(rows) if rows else 0):
        r = rows.get(h, {"flows": 0, "alerts": 0, "hosts": 0, "alert_keys": 0})
        hours.append({"hour": h, **r, **mem.get(h, {"rss_mib": None, "heap_mib": None})})
    return hours


def cumulative(hours, key):
    total, out = 0, []
    for h in hours:
        total += h[key]
        out.append(total)
    return out


def make(args):
    hours = profile(args.data, args.samples)
    doc = {
        "source": args.source,
        "hours": hours,
        "note": "per hour from the first stored event; memory = mean of the samples in that hour",
    }
    with open(args.output, "w") as f:
        json.dump(doc, f, indent=1)
    print(f"{len(hours)} whole hours written to {args.output}")
    return 0


def compare(args):
    ref = json.load(open(args.profile))["hours"]
    run = profile(args.data, args.samples)
    n = min(len(ref), len(run))
    if n == 0:
        print("no whole hour to compare yet")
        return 1
    ref, run = ref[:n], run[:n]
    keys = ["hosts", "alert_keys", "flows"]
    cum_ref = {k: cumulative(ref, k) for k in keys}
    cum_run = {k: cumulative(run, k) for k in keys}
    problems = []
    print("hour  hosts run/ref       alert keys run/ref   flows run/ref         rss run/ref MiB   heap MiB")
    for i in range(n):
        cells = []
        for k in keys:
            a, b = cum_run[k][i], cum_ref[k][i]
            off = (a - b) / b if b else 0.0
            cells.append(f"{a:>8,}/{b:<8,} {off:+4.0%}")
            if b and abs(off) > TOLERANCE:
                problems.append(f"hour {i}: {k} {off:+.0%}")
        rr, rf = run[i]["rss_mib"], ref[i]["rss_mib"]
        mem = f"{rr if rr is not None else '—':>6}/{rf if rf is not None else '—':<6}"
        if args.memory and rr and rf and abs(rr - rf) / rf > TOLERANCE:
            problems.append(f"hour {i}: memory {rr} vs {rf} MiB")
        heap = run[i]["heap_mib"]
        print(f"{i:>4}  {cells[0]}  {cells[1]}  {cells[2]}  {mem}   {heap if heap is not None else '—'}")
    print("match     " + ("yes" if not problems else "no: " + "; ".join(problems[:6])))
    return 0 if not problems else 1


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--data", required=True)
    m.add_argument("--samples", required=True)
    m.add_argument("-o", "--output", required=True)
    m.add_argument("--source", default="")
    c = sub.add_parser("compare")
    c.add_argument("--profile", required=True)
    c.add_argument("--data", required=True)
    c.add_argument("--samples", required=True)
    c.add_argument("--memory", action="store_true")
    args = p.parse_args()
    try:
        return make(args) if args.cmd == "make" else compare(args)
    except (OSError, sqlite3.Error, KeyError, ValueError) as e:
        print(f"soak-profile.py: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
