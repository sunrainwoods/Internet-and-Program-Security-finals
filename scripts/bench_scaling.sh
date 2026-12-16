#!/bin/sh
# bench_scaling.sh — E2：礦工數 1 / 2 / 4 / 8 擴展性測試，輸出 CSV（負責人：C）
#
# 用法：./scripts/bench_scaling.sh > results/scaling.csv
# 環境變數：JOBS（預設 12）、DIFF（預設 20）
set -e
cd "$(dirname "$0")/.."

JOBS=${JOBS:-12}
DIFF=${DIFF:-20}
BIN=./tests/test_engine

if [ ! -x "$BIN" ]; then
    echo "找不到 $BIN，請先執行 make tests/test_engine" >&2
    exit 1
fi

echo "miners,jobs_solved,difficulty,elapsed_ms,jobs_per_sec,total_hashes,hashes_per_sec"
for m in 1 2 4 8; do
    echo "執行 E2：miners=$m jobs=$JOBS difficulty=$DIFF ..." >&2
    "$BIN" e2 "$m" "$JOBS" "$DIFF"
done
