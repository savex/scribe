#!/bin/bash
# Runs one build at 1000/s for 20 min and samples RSS every 30 s.
D=$1; cd "$D"; rm -rf data; mkdir data
./scribe-load --rate 1000 --duration 35m --data-dir "$D/data" > result.txt 2>&1 &
PID=$!; echo "s,rss_kib" > rss.csv; s=0
while kill -0 $PID 2>/dev/null; do echo "$s,$(ps -o rss= -p $PID | tr -d ' ')" >> rss.csv; sleep 30; s=$((s+30)); done
wait $PID; echo "exit $?" >> result.txt
