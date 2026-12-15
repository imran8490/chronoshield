#!/bin/sh
set -u
LOG=/tmp/cs_v40_unknown.log

./timewitness "$LOG" &
TW=$!
./gateway &
GW=$!

cleanup() {
    kill "$GW" "$TW" 2>/dev/null
}
trap cleanup EXIT

sleep 3
echo "=== ACTUATOR UNAVAILABLE TEST ==="
./cmd_source normal 41
sleep 2

kill "$GW"
sleep 2
kill "$TW"
wait "$TW" 2>/dev/null

echo "=== LOG VERIFICATION ==="
./tw_verify "$LOG" || exit 1

echo "=== UNKNOWN OUTCOME REPLAY ==="
./tw_replay "$LOG" --rejects --limit 0
