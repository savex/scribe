#!/bin/bash
# Samples the soak's scribe-load every 5 min: RSS, open files, data size, spool files.
S=$(cd "$(dirname "$0")" && pwd)
PID=$(cat "$S/pid")
while kill -0 "$PID" 2>/dev/null; do
  rss=$(ps -o rss= -p "$PID" | tr -d ' ')
  fds=$(lsof -p "$PID" 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')
  dsz=$(du -sk "$S/data" | cut -f1)
  spool=$(find "$S/data" -path '*spool*' -type f 2>/dev/null | wc -l | tr -d ' ')
  echo "$(date -u +%FT%TZ),$rss,$fds,$dsz,$spool" >> "$S/samples.csv"
  sleep 300
done
