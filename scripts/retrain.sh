#!/bin/sh
# Rebuild the model from scratch: dump features with the C code, train, regenerate the compiled-in header.
# Training seeds 1000-1399, calibration seeds 2000-2199, evaluation seeds 5000+  (disjoint).
set -e
cd "$(dirname "$0")/.."
CC=${CC:-gcc}
mkdir -p build
$CC -std=gnu11 -O2 -Icore host/cs_sim.c core/*.c -lm -o build/cs_sim_nomodel
build/cs_sim_nomodel featdump --seeds 1000 1399 --scheduler-jitter --stride 4 --out ml/train.csv
build/cs_sim_nomodel featdump --seeds 2000 2199 --scheduler-jitter --stride 3 --out ml/val.csv
python3 ml/train.py
