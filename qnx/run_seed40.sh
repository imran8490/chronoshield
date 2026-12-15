#!/bin/sh
# ChronoShield live demo ON a QNX 8.0 target (QEMU or Pi 5).  Run from the directory holding the
# binaries (copy bin-<arch>/* and this script to the target, e.g. with scp).
#   ./run_demo.sh            full scripted demo (about 2.5 minutes)
# Each stage prints what it is about to do, so the output is self-explanatory when screen-recorded.
set -u
LOG=${CS_LOG:-/tmp/cs_tw.log}
BIN=${BIN:-.}
say() { echo; echo "=================== $* ==================="; }
pids=""
start() { "$@" & pids="$pids $!"; }
cleanup() { kill $pids 2>/dev/null; }
trap cleanup EXIT INT TERM

say "0. start TimeWitness (black box), actuator+watchdog, gateway"
start $BIN/timewitness "$LOG"; sleep 1
start $BIN/actuator;           sleep 1
start $BIN/gateway;            GW=$!; sleep 3

say "1. normal operation (legitimate controller)"
$BIN/cmd_source normal 41
say "2. REPLAY attack: captured valid packets re-sent"
$BIN/cmd_source replay 42
say "3. STALE attack: valid packets held back and delivered late"
$BIN/cmd_source stale 43
say "4. FORGED packets (bad MAC)"
$BIN/cmd_source forged 44
say "5. DRIP attack: rule-compliant timing manipulation - only the behavioural model sees it"
$BIN/cmd_source drip 45
say "6. KILL the security gateway (kill -9): actuator watchdog must drive the robot to the SAFE STATE"
$BIN/cmd_source normal 46 &
SRC=$!
sleep 6
kill -9 $GW
wait $SRC 2>/dev/null
sleep 2

say "7. forensic log: verify the hash chain"
sleep 1
$BIN/tw_verify "$LOG"
say "8. tamper with the log (flip one byte) - must be detected"
cp "$LOG" /tmp/cs_tw_v35_seed40_tampered.log
printf 'X' | dd of=/tmp/cs_tw_v35_seed40_tampered.log bs=1 seek=4000 conv=notrunc 2>/dev/null
$BIN/tw_verify /tmp/cs_tw_v35_seed40_tampered.log
say "9. counterfactual replay: what would each rejected command have done?"
$BIN/tw_replay "$LOG" --rejects --limit 0 || exit 1
echo; echo "demo finished"
