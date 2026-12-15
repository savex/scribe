import csv, json, sqlite3, sys, datetime as dt
# usage: analyse.py <folder with db/state.db and db/events.db> [samples.csv]
A = sys.argv[1]
rows = list(csv.DictReader(open(sys.argv[2] if len(sys.argv) > 2 else f"{A}/samples.csv")))
ts = lambda s: int(dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()*1000)
st = sqlite3.connect(f"{A}/db/state.db"); ev = sqlite3.connect(f"{A}/db/events.db")
first = [r[0] for r in st.execute("select first_seen from hosts order by 1")]
seen, keys = set(), []
for t, p in ev.execute("select ts, payload from events where kind='alert' order by ts"):
    j = json.loads(p); k = (j.get("host") or str(j.get("dst_ip")), j.get("process_path"))
    if k not in seen: seen.add(k); keys.append(t)
flows = [r[0] for r in ev.execute("select ts from events where kind='flow' order by ts")]
import bisect
out = []
t0 = ts(rows[0]["time_utc"])
for r in rows:
    t = ts(r["time_utc"])
    out.append(dict(t=r["time_utc"], h=round((t - t0)/3.6e6, 3), rss_mib=round(int(r["rss_kib"])/1024, 1),
        files=int(r["open_files"]), data_mib=round(int(r["data_kib"])/1024, 1), spool=int(r["spool_files"]),
        hosts=bisect.bisect_right(first, t), alert_keys=bisect.bisect_right(keys, t), flows=bisect.bisect_right(flows, t)))
json.dump(out, open(f"{A}/series.json", "w"))
# fits
def fit(xs, ys):
    n=len(xs); mx=sum(xs)/n; my=sum(ys)/n
    b=sum((x-mx)*(y-my) for x,y in zip(xs,ys))/sum((x-mx)**2 for x in xs); return b, my-b*mx
late = [o for o in out if o["hosts"] >= 50000]
b, a = fit([o["h"] for o in late], [o["rss_mib"] for o in late])
bk, _ = fit([o["alert_keys"] for o in late], [o["rss_mib"] for o in late])
bh, _ = fit([o["hosts"] for o in late], [o["rss_mib"] for o in late])
print(f"samples {len(out)}, span {out[-1]['h']} h; cache full (50k hosts) at {late[0]['h']} h")
print(f"after cache full: rss slope {b:.2f} MiB/h -> {a+b*24:.0f} MiB at 24 h if linear")
print(f"  per 1k new alert keys {bk*1000:.2f} MiB ({bk*2**20:.0f} B/key); per 1k hosts {bh*1000:.3f} MiB")
q=len(out)//4; import statistics as s
m2=s.median(o["rss_mib"] for o in out[q:2*q]); m4=s.median(o["rss_mib"] for o in out[3*q:])
print(f"NFR-5 now: median Q2 {m2} vs Q4 {m4} MiB ({(m4/m2-1)*100:+.0f} %), files {out[0]['files']}->{out[-1]['files']}, spool max {max(o['spool'] for o in out)}")
for o in out[::6]+[out[-1]]: print(o)
