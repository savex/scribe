#!/bin/bash
# 24 h soak (NFR-5): scribe-load at 50/s, sampled every 5 min (RSS, open files, data size).
S=$(cd "$(dirname "$0")" && pwd)
rm -rf "$S/data"; mkdir -p "$S/data"
caffeinate -i "$S/scribe-load" --rate 50 --duration 24h --data-dir "$S/data" --check > "$S/result.txt" 2>&1 &
CAF=$!
sleep 5
PID=$CAF  # macOS caffeinate runs the program in its own place
echo "$PID" > "$S/pid"
echo "time_utc,rss_kib,open_files,data_kib,spool_files" > "$S/samples.csv"
while kill -0 "$PID" 2>/dev/null; do
  rss=$(ps -o rss= -p "$PID" | tr -d ' ')
  fds=$(lsof -p "$PID" 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')
  dsz=$(du -sk "$S/data" | cut -f1)
  spool=$(find "$S/data" -path '*spool*' -type f 2>/dev/null | wc -l | tr -d ' ')
  echo "$(date -u +%FT%TZ),$rss,$fds,$dsz,$spool" >> "$S/samples.csv"
  sleep 300
done
wait $CAF
echo "exit $?" >> "$S/result.txt"
